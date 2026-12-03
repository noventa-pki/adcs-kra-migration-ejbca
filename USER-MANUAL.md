# PkiMigration - user manual

Version 1.0.3. For Windows PowerShell 5.1 and EJBCA 9 (verified with EJBCA Community Edition 9.6.3).

## Contents

1. [What the tool does](#1-what-the-tool-does)
2. [Requirements](#2-requirements)
3. [The package](#3-the-package)
4. [What a migration does, step by step](#4-what-a-migration-does-step-by-step)
5. [What a recovery does, step by step](#5-what-a-recovery-does-step-by-step)
6. [Migrating keys](#6-migrating-keys)
7. [Recovering a key](#7-recovering-a-key)
8. [After a run](#8-after-a-run)
9. [How long it takes](#9-how-long-it-takes)
10. [Troubleshooting](#10-troubleshooting)
11. [How keys and passwords are handled](#11-how-keys-and-passwords-are-handled)
12. [Command reference](#12-command-reference)

---

## 1. What the tool does

### Migration: AD CS to EJBCA

AD CS can archive the private keys of the certificates it issues (*key archival*). When those keys have to
move to EJBCA, the tool takes them, one certificate after the other:

- it reads the archived key from the CA, the way a Key Recovery Agent (KRA) does;
- it builds a keystore (the certificate and the key) in memory;
- it imports the keystore into EJBCA as the key recovery data of a new end entity;
- it proves that EJBCA holds the key: it recovers the key from EJBCA once and compares it with the source key;
- it writes one journal record per key.

The certificate itself is not replaced. The original AD CS certificate is stored on the EJBCA end entity,
and a later recovery hands out exactly that certificate with its key.

### Recovery: a key out of EJBCA

For one migrated certificate, the tool takes the key out of EJBCA and writes a keystore (a `.pfx` file)
that holds the original certificate and the private key, nothing else. A service desk uses it when
somebody needs an archived key back: a lost profile, a re-installed computer, a misplaced smartcard.

### What the tool never does

- It changes nothing on AD CS. The CA database is read; no certificate is revoked there, no request altered.
- It never revokes the original certificate.
- It writes no keystore to disk during a migration. A keystore is written only where a recovery puts it,
  or when a migration is told to deliver keystores (section 6.4).
- It does not delete anything on EJBCA. A migration adds end entities; it does not change existing ones.

### One thing to know about EJBCA key recovery

EJBCA does not hand a stored key out on its own. For every recovery it issues a *new* certificate of its
own around the key (unless the end entity profile is set to reuse the original). The tool treats that
certificate as a by-product: it revokes it right after each recovery and hands out the original
certificate instead.

So a migration needs the right to revoke on EJBCA - unless you decide to leave those certificates valid
(section 6.4, `-KeepIssuedCertificate` and the tick box on the wizard's summary page).

---

## 2. Requirements

### 2.1 The computer

- Windows 10, Windows 11, Windows Server 2016 or later, with **Windows PowerShell 5.1** (`powershell.exe`).
  The tool was verified on Windows Server 2025. It is not tested with PowerShell 7.
  On Windows Server 2016 and 2019 with .NET Framework 4.8, take a package newer than
  `PkiMigration-1.0.0-0c52742`: the wizards of that package and of every earlier one did not start there
  (section 10).
- Nothing has to be installed. The tool uses only what Windows brings along: no `certutil`, no `certreq`,
  no PSPKI, no EJBCA command line.
- The computer must reach the AD CS CA and the EJBCA server over the network (EJBCA on its HTTPS port,
  by default 8443).
- The first time the module is used it compiles a small piece of code that is part of it. That takes a
  few seconds; no developer tools are needed for it.

### 2.2 The account you run it under

Run the tool as the account that is the Key Recovery Agent. It needs:

- **The KRA certificates with their private keys**, in the personal certificate store of that account
  (`CurrentUser\My`). Every KRA certificate that ever archived keys belongs there, an expired one too:
  older keys were encrypted to older KRA certificates.
- **On the AD CS CA:** the role of certificate manager (the permission *Issue and Manage Certificates*).
- **For EJBCA:** the administrator's client certificate - the same `.pfx` you use for the EJBCA Admin Web -
  with its private key, imported into the same `CurrentUser\My` store. The administrator needs the right
  to create end entities, to import key recovery data and to revoke certificates.

Start the tool from a session of that account. The store of another administrator does not hold the
KRA keys.

### 2.3 EJBCA, prepared once

1. **Key recovery switched on.** Admin Web, *System Configuration*: *Enable Key Recovery*.
2. **An active CA whose subject DN is exactly the subject DN of the AD CS CA.** The import and every
   recovery are addressed by that DN. Two ways:
   - Create a new, empty CA in EJBCA under that DN (a *placeholder CA*). This is the recommended way,
     because the private key of the AD CS CA stays where it is. The migration wizard can create it
     (page 3), or lists what an EJBCA administrator has to enter in the Admin Web.
   - Or import the AD CS CA itself, with its key. This moves the CA's private key into EJBCA.

   Importing only the AD CS CA's *certificate* is not enough: such a CA is "not active" in EJBCA.
   The CA must also have an RSA `keyEncryptKey` bound on its crypto token, and **Enforce key renewal**
   must be unticked (*CA Functions*, *Certificate Authorities*, *Edit CA*): a recovery issues a new
   certificate around the same public key that is already on the imported original, and EJBCA refuses
   that while *Enforce key renewal* is on (unless EJBCA holds the real AD CS CA key and the end entity
   profile has *Reuse old certificate* ticked). *Enforce unique public keys* can stay ticked.
3. **The REST certificate API switched on.** Admin Web, *System Configuration*, *Protocol Configuration*,
   *REST*: *REST Certificate Management V2*. The keys are imported over this API. When it is switched
   off, the tool says so and stops before it touches anything; it never falls back to another way.
4. **An end entity profile** that allows key recovery and clear-text passwords, with *Reuse old
   certificate* switched off. The built-in profile `EMPTY` is used by default and needs no change.

---

## 3. The package

```
PkiMigration-<version>-<commit>\
    README.md                            the package in short, and how to start
    USER-MANUAL.md                        this manual
    LICENSE                              the MIT license the tool is published under
    scripts\Invoke-PkiBulkMigration.ps1   a migration from the command line
    src\PkiMigration\                     the PowerShell module "PkiMigration"
        PkiMigration.psd1, PkiMigration.psm1
        Private\, Public\                 the functions of the module
        Gui\MigrateWizard.ps1             the migration wizard (a window)
        Gui\RecoverWizard.ps1             the recovery wizard (a window)
```

- Unpack the zip and work from that folder. The scripts find the module by their own place in it, so
  keep the layout as it is.
- Use `powershell.exe` (Windows PowerShell), not `pwsh`.
- If the execution policy of the computer blocks the scripts, start them with `-ExecutionPolicy
  Bypass` as the samples do, or sign the files.
- Next to the zip: its `.sha256` and a `.manifest.txt` that names the version and the commit it was built from.
- The tool is published under the MIT license; the license text is in `LICENSE` in this folder.

---

## 4. What a migration does, step by step

For every key of the plan:

1. **Find the certificate** in the CA database of AD CS, by its serial number.
2. **Read the archived key** from the CA.
3. **Decrypt it with a KRA key** and build a keystore in memory. The keystore gets a random password that
   is never stored. The key's *fingerprint* is taken here: a SHA-256 hash over the key's numbers that does
   not reveal the key.
4. **Settle the name** of the EJBCA end entity the key goes under: `mig-` followed by the serial number.
   If EJBCA already has that name for another end entity, the next free name is taken (`-2`, `-3`, ...)
   and the journal says so.
5. **Import the keystore into EJBCA** over the REST API. As soon as a batch is imported, its keystores
   are dropped from memory. What stays for the verification is the certificate (public) and the
   fingerprint.
6. **Recover the key from EJBCA once.** The end entity gets a random one-time password for it. This is
   the proof that EJBCA holds the key.
7. **Revoke the certificate EJBCA issued** for that recovery.
8. **Verify.** The fingerprint of the key EJBCA handed back must be the source key's (the same key gives
   the same fingerprint however it was encoded, so this says as much as comparing the keys number by
   number), and its certificate must have the source certificate's public key. The original certificate
   must be on the end entity, byte for byte. A key whose original certificate EJBCA does not hold counts
   as failed, and so does a key that is not the source key. Then the recovered key is zeroed.
9. **Lock the end entity** (EJBCA status "generated"), as a completed recovery leaves it.
10. **Write the journal record** of the key.

Two rules hold for a whole run:

- **A key that cannot be recovered from AD CS does not stop the run.** It is recorded as failed with its
  reason, and the other keys are migrated. The script then ends with exit code 1.
- **AD CS or EJBCA not answering ends the run.** A call that is not answered is tried twice more; when
  that does not help either, every key would fail the same way, so the run stops.

---

## 5. What a recovery does, step by step

For one certificate whose key was migrated:

1. **Resolve.** The certificate is read from EJBCA. It must be one of the end entity's certificates and
   must not be revoked.
2. **Set a password.** The end entity gets a fresh random password; a recovery uses it up. It is never
   the password you chose for the keystore.
3. **Recover.** EJBCA hands the key back, wrapped in a new certificate of its own. The tool rebuilds the
   keystore so that it holds the original certificate with the key.
4. **Verify.** The certificate in the keystore is byte-identical to the original, and the private key is
   proven to be the certificate's key. Anything else is a failure, and no keystore is written.
5. **Revoke** the certificate EJBCA issued in step 3.
6. **Write the keystore** (certificate and key, no chain) to the path you gave.
7. **Lock the end entity** with a new random password that is never stored.

When a step fails, nothing is written, the end entity is locked again, and whatever EJBCA had issued by
then is revoked. The result says which step failed. The one exception is a recovery with the revocation
turned off: the certificate EJBCA issued then stays valid also when the recovery fails, and the result
page names it with the command that revokes it.

---

## 6. Migrating keys

There are two ways: the migration wizard (a window) and the bulk script (the command line). Both do the
same and write the same kind of journal.

### 6.1 With the migration wizard

```powershell
# In the folder of the unpacked package, in Windows PowerShell, as the Key Recovery Agent:
powershell -STA -ExecutionPolicy Bypass -File .\src\PkiMigration\Gui\MigrateWizard.ps1
```

| Page | What you do |
|---|---|
| **1. Source CA** | Press **Discover CAs**: the CAs of Active Directory are listed. Pick the one whose keys you migrate, or type a CA's configuration (`server\CAName`) when it is not in the list. The source issuer DN is the subject of that CA's certificate; the wizard fills it in as soon as the CA is chosen. **Next** stays blocked until a KRA certificate with a private key is in your store. |
| **2. Target EJBCA** | Enter the EJBCA URL (for example `https://ejbca.contoso.com:8443`) and pick the administrator certificate. Tick **Allow untrusted TLS** when this computer does not trust the certificate of EJBCA (a self-signed one in a test environment). |
| **3. Configuration check** | Press **Check EJBCA / detect target CA**. The page shows the EJBCA version and its CAs, selects the CA that has the source issuer DN (only that one can be picked), and says whether key recovery is enabled in EJBCA System Configuration, whether you may revoke, and whether the REST import is available. *Recovery cert* tells what a recovery will do with the certificate. |
| **4. Certificates to migrate** | Pick the archival **template** (templates published on the chosen CA are listed first; custom Schema v2/v3/v4 templates are queried by OID). Narrow the list with **FILTER** (matches Subject, UPN, Requester, or Serial), press **Load**, then **Select all** - or pick rows one by one (click: only that row, Ctrl+click: add or remove a row, Shift+click: a range); **Clear selection** unpicks everything. Certificates issued with an empty Subject (SAN-only) are shown with their UPN and Requester. A picked row has a blue background. The list shows under which name each key goes to EJBCA (*Planned as*). |
| **5. Summary** | Review the plan. **Dry run** makes read-only checks (EJBCA connection, target CA, key recovery, revoke right, recovery certificate, REST import, KRA certificate, source certificates) and imports nothing. **Run** migrates. **Keys checked in parallel after the import** is how many keys the run verifies at the same time (6 unless you change it). |
| **Running** | How many keys are finished, the progress bar, and under it about how long the run still needs ("About 35 min left - ready at 14:35"). **Cancel** stops the run. |
| **Results** | The reconciliation: for every key, read from EJBCA, whether its certificate is there (*Migrated*, *Not migrated*, *Present but different* or *Unknown*). **Export report...** writes it as JSON. |

Notes:

- **Source issuer DN** is the subject of the chosen CA's certificate and is filled in by the wizard as soon
  as the CA is chosen; the box is then read-only (grey). It can be typed into only when the wizard could
  not read that certificate and says so: a CA that is switched off or not reachable. A CA whose
  certificate was renewed under another subject issued certificates before that under the old name; when
  such certificates are to be migrated, use the bulk script with `-IssuerDn` (section 6.2): the wizard
  shows the subject of the CA's current certificate.
- If no EJBCA CA has the source issuer DN, page 3 says so and **Run** is refused. The page then offers
  to create the placeholder CA: **From this wizard** (over the EJBCA command line; its access has to be
  filled in), or **In EJBCA itself** with the list of everything to enter (**Copy the properties**), or
  **Copy the ejbca.sh command** for somebody who has the EJBCA host's command line.
- The tick box **Revoke the certificates EJBCA issues during the run** is on. Leave it on unless you
  have a reason: unticked, one certificate of EJBCA's own stays valid per key. You are asked to confirm,
  and the run log names every certificate left valid with the command that revokes it.
- **Keys checked in parallel after the import** takes a whole number from 1 to 64. Leave it at 6 when you
  are unsure. More workers are faster only until EJBCA's processors are full; a run is refused while the
  box holds anything else.
- With a long list, a **progress window** is on top while the list is loaded and while **Select all** runs
  (from 1,000 rows): it says how far it is and has **Cancel**. Loading takes a few seconds for tens of
  thousands of certificates; Select all a fraction of a second. Cancel during the loading leaves the list
  on screen as it was; Cancel during Select all leaves the selection as it was.
- The line under the progress bar says about how long the run still needs and when it should be done ("About
  35 min left - ready at 14:35"). It is an estimate, made again every second from what the run has shown so
  far. While the keys are read from AD CS the line says how long the rest of the reading takes; how long the
  import and the checks after it take is not known until they begin - unless an earlier run in the same
  wizard session said how fast the checks go, then that is used and the line says so. The first checks of a
  run take longer than the rest (every worker starts up in them), so the figure is marked "still an estimate"
  until ten keys are finished. From then on it was within a few per cent of the truth on the lab's runs,
  except in the last few per cent of a run, where it is a little too short (the last keys are checked by
  fewer workers).
- The wizard takes no password. It hands out no keystore, so there is nothing a password of yours could
  protect there; see section 6.2 when you want keystores delivered to a folder.
- The wizard's own files are in `%TEMP%`: the journal (`pkimig-gui-*.jsonl`), the plan and the run log
  (`pkimig-gui-*.log`). The status bar shows their folder during and after a run. Files of runs older
  than 24 hours are removed when the next run starts.
- A wizard that is open keeps the code it was started with. After a new package: close it, start it again.
- The wizard can start pre-filled from a JSON file (`-Preset <file>`), which spares typing the same
  values every time.

### 6.2 From the command line

The script `scripts\Invoke-PkiBulkMigration.ps1` migrates a plan of certificates. The samples use these
values; replace them with yours.

```powershell
# In the folder of the unpacked package, in Windows PowerShell, as the Key Recovery Agent.
Import-Module .\src\PkiMigration\PkiMigration.psd1

$ca       = 'CA01\Contoso-Issuing-CA-01'                   # the AD CS CA: its computer name, a backslash, the CA name
$issuerDn = 'CN=Contoso-Issuing-CA-01,DC=contoso,DC=com'   # the subject DN of that CA
$ejbca    = 'https://ejbca.contoso.com:8443'

# The administrator certificate for EJBCA, from your own store (it must hold its private key)
$thumb = (Get-ChildItem Cert:\CurrentUser\My |
          Where-Object { $_.Subject -eq 'CN=SuperAdmin' } | Select-Object -First 1).Thumbprint
```

**Check everything first.** The pre-flight is read-only on AD CS and on EJBCA.

```powershell
$c = Resolve-ClientCertificate -Thumbprint $thumb -RequirePrivateKey

$r = Test-PkiMigrationPreflight -AdcsCaConfig $ca -IssuerDn $issuerDn -BaseUri $ejbca -ClientCertificate $c `
        -RequireRestImport -EeProfile EMPTY

$r.Ok                                                   # True when every check passed
$r.Checks | Format-Table Name, Ok, Detail -AutoSize -Wrap
```

**Make the plan.** The plan is a CSV file with the serial numbers of the certificates whose keys you
migrate. This makes one from the CA database: every issued certificate whose common name starts with
`enc-`.

```powershell
Get-AdcsIssuedCertificate -CaConfig $ca -Out 'CommonName,SerialNumber' |
    Where-Object { $_.CommonName -like 'enc-*' } |
    Select-Object @{ Name = 'SearchToken'; Expression = { $_.SerialNumber } } |
    Export-Csv .\plan.csv -NoTypeInformation -Encoding ASCII
```

The file then looks like this:

```
SearchToken
1A2B3C4D5E6F0A1B2C3D4E5F60718293
33A1B0000000000000AB12CD34EF5678
```

**Migrate.** Every keystore and every end entity gets its own random password; nothing is written to disk.

```powershell
$run = @{
    PlanPath                  = '.\plan.csv'
    AdcsCaConfig              = $ca
    IssuerDn                  = $issuerDn
    EjbcaBaseUri              = $ejbca
    ClientCertificateThumbprint = $thumb
    JournalPath               = '.\migration-run-001.jsonl'
    AllowUntrustedCertificate = $true      # only when this computer does not trust EJBCA's certificate
}

.\scripts\Invoke-PkiBulkMigration.ps1 @run
```

**Try the keys of a run again** after their cause is fixed, with the same journal: the keys that are done
are not done again.

```powershell
.\scripts\Invoke-PkiBulkMigration.ps1 @run -Resume
```

**Deliver every migrated key as a keystore too**, into a folder, protected with a password of yours:

```powershell
$secure = Read-Host 'Password for the delivered keystores' -AsSecureString

.\scripts\Invoke-PkiBulkMigration.ps1 @run -RecoveredPfxDirectory 'D:\Delivery' -PfxPassword $secure
```

Your password protects only these delivered keystores (and opens keystore files of a plan, section 6.3).
Every keystore that goes to EJBCA and every end entity gets its own random one-time password anyway, so
your password is not sent to EJBCA when the keys come from AD CS.

The script takes that password only as a SecureString, or asks for it (`-AskForPassword` instead of
`-PfxPassword`). Typed on a command line, a password stays in the console history and can be read from
the screen and from process logs - the script refuses it then and touches nothing.

### 6.3 The plan file

A CSV file. Which columns it needs depends on where the keys come from.

**Keys archived in AD CS** (the script is given `-AdcsCaConfig`): one column.

| Column | Meaning |
|---|---|
| `SearchToken` | The certificate's serial number (hexadecimal, with or without spaces). Other things AD CS can search for - a common name, a user principal name, a thumbprint - are accepted too, but a serial number names exactly one certificate. |

The script reads each key from AD CS itself and names the end entity `mig-<serial number>`.

**Keystores that exist already** as files (no `-AdcsCaConfig`): the script needs the password of those
files, as a SecureString (`-PfxPassword`) or asked for (`-AskForPassword`). EJBCA has to open these
files, so they are sent with their password, inside TLS.

| Column | Meaning |
|---|---|
| `EjbcaUsername` | The name of the end entity the key goes under. Must be unique in the plan. |
| `SerialNumber` | The serial number of the certificate in the keystore. |
| `IssuerDn` | The issuer DN of that certificate. |
| `SourcePfxPath` | The keystore file (a `.pfx` with the certificate and the key). A relative path (`.\keys\u1.pfx`) is from the PowerShell location when the script starts - as for the script's own file parameters. |

### 6.4 Options of the bulk script

| Parameter | Meaning | Default |
|---|---|---|
| `-PlanPath` | The plan file (section 6.3). | - |
| `-EjbcaBaseUri` | EJBCA's URL, for example `https://ejbca.contoso.com:8443`. Required. | - |
| `-JournalPath` | The journal file (section 6.5). Required. | - |
| `-AdcsCaConfig` | The AD CS CA, as `computer\CAName`. Given: the keys are read from AD CS. | - |
| `-IssuerDn` | The subject DN of the AD CS CA. Give it: it is checked against EJBCA before anything is touched. | - |
| `-ClientCertificateThumbprint` | The thumbprint of the EJBCA administrator certificate in `CurrentUser\My`. | - |
| `-ClientCertificatePath`, `-ClientCertificatePassword` | The same certificate as a `.pfx` file and its password, instead of the thumbprint. | - |
| `-AllowUntrustedCertificate` | Accept EJBCA's TLS certificate although this computer does not trust it. For a test environment. | off |
| `-WorkerCount` | How many keys are verified in parallel after the import: a whole number from 1 to 64. More is faster until EJBCA's processors are full (section 9). | 6 |
| `-KraStoreLocation` | Where the KRA certificates are: `CurrentUser` or `LocalMachine`. | `CurrentUser` |
| `-EeProfile`, `-CertProfile` | The end entity profile and the certificate profile on EJBCA. | `EMPTY`, `ENDUSER` |
| `-PfxPassword` | A password of yours, as a SecureString - never as plain text on the command line (the script refuses that). It protects the keystores written to `-RecoveredPfxDirectory` and opens the keystore files of a plan. Nothing else uses it: every keystore that goes to EJBCA and every end entity gets its own random one-time password. | none |
| `-AskForPassword` | Asks for that password (hidden input) when the run needs one and `-PfxPassword` was not given. It needs someone at a keyboard: in a session without one (a scheduled task, an input that is redirected) the run stops at once - give the password as a SecureString there. | off |
| `-RecoveredPfxDirectory` | A folder. Given: the run also writes every migrated key as a keystore into it (needs `-PfxPassword` or `-AskForPassword`). | no keystore on disk |
| `-KeepIssuedCertificate` | Leave the certificates EJBCA issues for the recoveries valid, instead of revoking them. The run then needs no right to revoke. The journal and the summary name every certificate left valid. | off |
| `-Resume` | Skip the keys that a journal records as completed, and try the failed ones again. Needs the journal of the earlier run. | off |
| `-Sweep`, `-Repair` | Find - and with `-Repair`, undo - what a run that was interrupted left on EJBCA (section 8.3). | - |
| `-SweepParallel` | With `-Sweep`: how many lookups on EJBCA run at the same time. | 8 |
| `-SkipRecovery` | Only import the keys; do not recover and verify them. | off |
| `-ImportMethod` | `Rest` (the default). `Cli` imports over the EJBCA command line instead - only on purpose: it leaves the keystores on the EJBCA host and the keystore passwords in that host's logs, and it needs the parameters `-SshHost`, `-SshUser`, `-SshKeyFile`. | `Rest` |

### 6.5 What the script prints and writes

**On the screen:** one progress line every 50 keys while the keys are read from AD CS; then, at the end,
a summary with the counts (`Total`, `Completed`, `AlreadyDelivered`, `Failed`, `KeyVerified`,
`IssuedCertificatesRevoked`), the times, and a table of the failed keys with their reasons. Every key of
the plan is in that summary and in the journal, also when one of the parallel workers itself failed: its
keys are `Failed` with the worker's error.

**The journal** (`-JournalPath`) is a text file with one JSON record per line:

| Record | Says |
|---|---|
| first record | The settings of the run: import method, number of keys, how the keystores were protected. |
| `Recovered` | A key was read from AD CS and is ready for the import. |
| `Import` | A key was imported into EJBCA. `KeystoreReleased` says that the keystore built from the archived key was zeroed and dropped from memory after the import. |
| `Result` | The outcome of a key: `Completed`, `AlreadyDelivered` (EJBCA had no recovery data left for it: not a failure) or `Failed`, with the reason, whether the key was verified, `KeySha256` (the fingerprint of the source key the verification was decided on - a hash, not the key), and the serial number and state of the certificate EJBCA issued for it. |
| `Renamed` | A key went under another name than planned, because EJBCA had that name already. |
| `Worker` | Something went wrong with one of the parallel workers itself (it does rarely): its module was loaded only on the second try, it ended with an error, or every key of it failed. The keys' own outcomes are still in their `Result` records. |
| `Sweep` | What a sweep found or repaired. |

The journal never contains a password. Keep it: it is the record of the migration.

**Exit code** of the script:

| Code | Meaning |
|---|---|
| 0 | Every key is migrated and verified (or was already). |
| 1 | One or more keys failed. The others are migrated. The journal and the table name them. |
| 3 | Only with `-Sweep` without `-Repair`: there is something to repair. Nothing was changed. |

---

## 7. Recovering a key

### 7.1 With the recovery wizard

```powershell
# In the folder of the unpacked package, in Windows PowerShell, as the EJBCA administrator:
powershell -STA -ExecutionPolicy Bypass -File .\src\PkiMigration\Gui\RecoverWizard.ps1
```

| Page | What you do |
|---|---|
| **1. Connect to EJBCA** | The EJBCA URL and the administrator certificate. Press **Test connection**; the status bar names the EJBCA version and its CAs, and warns when the certificate may not revoke. |
| **2. Find the certificate** | Say where to look (subject DN, common name, organizational unit, organization or end entity name) and how (contains, begins with, equals), then **Search**. Pick the end entity in the upper list, then its certificate in the lower one. Only an imported original can be picked: a certificate EJBCA issued itself is listed, but cannot be recovered. |
| **3. Confirm the recovery** | A ticket number or reference (it goes into the journal), the folder for the keystore, and the keystore password: random (shown once at the end) or your own. Two tick boxes, both on: revoke the certificate EJBCA issues during the recovery, and lock the end entity afterwards. |
| **Recovering** | The steps as the journal reports them. A few seconds. |
| **Result** | The keystore, its password (**Show** / **Copy** - it exists nowhere else) and what was verified. **Export report...** writes the result as JSON. **Delete the local copy...** removes the keystore again. |

When a recovery fails, the result page says what was done on EJBCA and whether a certificate of EJBCA's
own is still valid there, with the command that revokes it.

A password of your own is not shown anywhere: the wizard keeps it the way Windows keeps a password box
(encrypted, while the wizard runs) and hands it to the recovery without turning it into text.

Next to the keystore the folder gets `recovery-journal.jsonl`: what was done to which certificate, never
a password.

### 7.2 From the command line

```powershell
# In the folder of the unpacked package, in Windows PowerShell, as the EJBCA administrator.
Import-Module .\src\PkiMigration\PkiMigration.psd1

$ejbca    = 'https://ejbca.contoso.com:8443'
$issuerDn = 'CN=Contoso-Issuing-CA-01,DC=contoso,DC=com'
$thumb = (Get-ChildItem Cert:\CurrentUser\My |
          Where-Object { $_.Subject -eq 'CN=SuperAdmin' } | Select-Object -First 1).Thumbprint
$c = Resolve-ClientCertificate -Thumbprint $thumb -RequirePrivateKey
```

Find the end entity and its certificates:

```powershell
# 1. The end entity: by its name, or by a part of its subject DN
Find-EjbcaEndEntity -SearchText 'jane.doe' -BaseUri $ejbca -ClientCertificate $c

# 2. Its certificates. The original (imported from AD CS) is the one that can be recovered.
Get-EjbcaArchivedCertificate -Username 'mig-1a2b3c4d5e6f0a1b2c3d4e5f60718293' -BaseUri $ejbca -ClientCertificate $c |
    Format-Table Source, SubjectDn, SerialNumber, NotAfterUtc, Recoverable -AutoSize
```

Recover the key into a keystore:

```powershell
$r = Restore-EjbcaArchivedKey -Username 'mig-1a2b3c4d5e6f0a1b2c3d4e5f60718293' `
        -SerialNumber '1A2B3C4D5E6F0A1B2C3D4E5F60718293' -IssuerDn $issuerDn `
        -BaseUri $ejbca -ClientCertificate $c `
        -OutputPfxPath 'D:\Delivery\jane.doe.pfx' `
        -JournalPath 'D:\Delivery\recovery-journal.jsonl' -Reference 'INC-4711'

$r.Outcome               # Recovered, or Failed
$r.PfxPath               # the keystore
$r.Password              # the generated password: it exists only here. Do not write $r to a log.
$r.KeyVerified           # True: the key is the certificate's key
$r.CertificateVerified   # True: the certificate in the keystore is the original
```

Options: `-SecurePassword` gives the keystore a password of yours (at least 8 characters) instead of a
random one - as a SecureString, for example from `Read-Host 'Keystore password' -AsSecureString`. It
protects the keystore only; the end entity always gets its own random password. (`-PfxPassword` takes it
as text, for a password that is not a person's: text cannot be wiped from memory.) `-KeepIssuedCertificate`
leaves the certificate EJBCA issues valid. `-AllowUntrustedCertificate` accepts an EJBCA certificate this
computer does not trust. When the EJBCA CA is the CA that signed the original certificate and the end
entity profile reuses certificates, EJBCA issues nothing (`$r.NoCertificateIssued` is True).

Hand the keystore and its password to the requester over two ways, and delete the local copy afterwards.

---

## 8. After a run

### 8.1 Verify

The wizard's **Results** page and **Run reconciliation** read EJBCA and compare, for every key of the
selection, whether its certificate is on the end entity. From the command line:

```powershell
# The keys a journal records as completed, checked against EJBCA (read-only)
$keys = @(Get-PkiMigrationJournal -Path .\migration-run-001.jsonl |
          Where-Object { $_.RecordType -eq 'Result' -and $_.Status -in 'Completed', 'AlreadyDelivered' } |
          Select-Object EjbcaUsername, SerialNumber)

Test-EjbcaMigrationState -BaseUri $ejbca -ClientCertificate $c -Entries $keys -DefaultIssuerDn $issuerDn -AllowUntrustedCertificate |
    Group-Object Verdict | Select-Object Name, Count
```

| Verdict | Meaning |
|---|---|
| `Migrated` | The certificate is on the end entity it was migrated to. |
| `NotMigrated` | Nothing is there. |
| `PresentButDifferent` | A certificate is there, but it is another one. |
| `Unknown` | EJBCA could not be asked, or the end entity could not be identified. |

### 8.2 Continue an interrupted run

Start the script again with the same plan and the same journal, plus `-Resume`. The keys the journal
records as completed are not done again; the others - also those that failed - are tried again.

### 8.3 What a run that died left on EJBCA

A run that is killed while keys are in flight (a logoff, a reboot, a crash) can leave two things on
EJBCA for the keys it was working on:

- a certificate EJBCA issued for a recovery, and that was never revoked;
- an end entity that is still "re-armed" for a recovery instead of locked.

The sweep finds both for the certificates of the plan, and repairs them when you say so. No run starts it
by itself.

```powershell
# 1. The report: nothing is changed. Exit code 3 when there is something to repair.
.\scripts\Invoke-PkiBulkMigration.ps1 @run -Sweep

# 2. The repair: revokes those certificates and puts those end entities back to "generated".
.\scripts\Invoke-PkiBulkMigration.ps1 @run -Sweep -Repair
```

In the wizard it is the button **Check EJBCA for what an interrupted run left...** on the summary page:
it reports, and asks before it repairs.

---

## 9. How long it takes

Measured in a test lab, on a computer with two processors, against an EJBCA (4 processors) on a second
computer, with 3 workers and an EJBCA whose database had no index for the lookups the verification makes:

| Step | 1,500 keys | 15,000 keys |
|---|---|---|
| Reading a key from AD CS (one key after the other) | about 0.16 s a key | about 0.25 s a key |
| Import into EJBCA | about 0.01 s a key | about 0.01 s a key |
| Verification after the import | about 0.64 s a key | about 1.2 s a key |
| **In all** | **about 20 minutes** | **about 6 hours** (5 h 56 min measured) |

The wizard adds a few seconds at the start (a fraction of a second to select 15,000 rows since 2026-11-29;
17 seconds before that) and a read-only reconciliation at the end (22 minutes for 15,000 keys).

In a large run, four fifths of the time is the verification after the import. Each key makes six calls to
EJBCA; what makes them slow is on EJBCA's side: to answer, it looks the key and its certificates up in
tables of its database, and when they have no index for that it reads them from the first row to the last.
How fast the verification is therefore depends on EJBCA's database, not on this computer:

| The lab's EJBCA | One key's six calls, one worker | Keys a minute with 3 workers | 6 workers | 12 workers |
|---|---|---|---|---|
| Embedded H2 database, no index (the table above) | 2.7 s | 56 | 90 | 128 |
| MariaDB, primary keys only | 1.3 s | 117 | 205 | 239 |
| MariaDB with EJBCA's own index script (`create-index-ejbca.sql`) | 0.8 s | 192 | 293 | 319 |
| The same with one more index, on `KeyRecoveryData` | 0.7 s | 219 | 315 | 305 |

Two things follow. **The number of workers** (6 by default in the script and in the wizard; 1 to 64 can be
set) helps until EJBCA's processors are full: with the indexes, 6 workers verify about half as many keys
again as 3, and 12 add nothing. **Indexes on EJBCA's database** help more than any number of workers, but
they are a change to EJBCA that needs its vendor's word - in production do not make it without that
(`docs/ejbca-database-indexes.md` has what was measured and what to ask). With EJBCA's index script and
6 workers a 15,000-key run would spend about 50 minutes on the verification instead of 4 h 50 min - a
calculation from runs of 120 keys, not a measured run of that size. More processors on the migration
computer make little difference: the keys are read from AD CS one after the other, and the verification
waits for EJBCA. How this was measured: `reports/performance-report.md`, sections 10.6 and 10.7.

---

## 10. Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| `No KRA certificate with a private key in CurrentUser\My` | The account has no KRA certificate with its key. | Import the KRA certificate *with its private key* into the personal store of the account you run the tool under. All KRA certificates belong there, expired ones too. |
| `Could not decrypt the recovery blob (is the matching KRA certificate present, even if expired?)` | The key was archived to another KRA certificate than those in the store. | Add the KRA certificate that was in use when the key was archived. |
| `EJBCA's REST certificate API is switched off or not usable` | The REST certificate API is disabled on EJBCA (it is off on a fresh installation). | An EJBCA administrator switches it on: Admin Web, *System Configuration*, *Protocol Configuration*, *REST*, *REST Certificate Management V2* - or `ejbca.sh config protocols enable --name 'REST Certificate Management V2'` on the EJBCA host. |
| `key recovery is DISABLED in EJBCA System Configuration` | *Enable Key Recovery* is not switched on in EJBCA. | An EJBCA administrator switches it on in Admin Web: *System Configuration*, *Basic Configurations*, tick *Enable Key Recovery*, *Save*, and confirms the target CA has an RSA `keyEncryptKey`. |
| `CertificateCreateException: User '...' is not allowed to use same key as another certificate is using` | The target CA in EJBCA has **Enforce key renewal** turned on. During a recovery EJBCA issues a new certificate around the recovered key, which shares the public key of the original imported certificate, and that CA setting blocks reusing any existing public key even for the same end entity. | In EJBCA Admin Web: *CA Functions*, *Certificate Authorities*, select the CA, *Edit CA*, untick **Enforce key renewal**, *Save*, then retry the recovery. (*Enforce unique public keys* can stay ticked.) |
| `recover: The keystore could not be read: DER: indefinite or oversized length (not DER)` | The package `PkiMigration-1.0.2-5d04290` or an older one. EJBCA answered the recovery with its keystore stored the way BouncyCastle stores one by default - without lengths, long octet strings in segments (BER) - and the keystore reader of those packages reads only the form with lengths (DER). EJBCA 9.6.3 Community answers in DER; an EJBCA of another version or setup can answer in BER. | Take a package of 1.0.3 or newer: its reader reads both forms. The failed attempt had already made EJBCA issue its certificate for the recovery, and the tool of those packages could not name it, so that certificate is still valid: revoke it with `Revoke-EjbcaIssuedCertificate -Username <name>` (section 12) or in EJBCA Admin Web. It is the end entity's newest certificate; the imported original is the older one. |
| `No EJBCA CA has the source issuer DN` (or, in the wizard, `Target match: Missing`) | EJBCA has no active CA under the subject DN of the AD CS CA. | Create it (section 2.3). The wizard's page 3 helps; the run is refused until it exists. |
| The administrator certificate `may not revoke` | Every recovery makes EJBCA issue a certificate, which the tool revokes. | Give the administrator the right to revoke end entities - or turn the revocation off (`-KeepIssuedCertificate`, or the tick box) when that is acceptable. |
| `The original certificate is not on the end entity ... in EJBCA, so no keystore with it can be made` | After the import, EJBCA does not list the original certificate on the end entity. The key counts as failed. | Look where the certificate is (`Get-EjbcaArchivedCertificate -Username <name>`): on another end entity, or the end entity was changed by hand. Fix that and run again with `-Resume`. |
| `skipped <name> (<serial>): recover-adcs: ...`, and `Failed` at the end | The key could not be read from AD CS: no such certificate in the CA database, no archived key, or the blob cannot be decrypted. | The other keys are migrated. Fix the cause and run again with `-Resume`. When *every* key fails the same way, the cause is common: usually a KRA certificate is missing. |
| `keyRecoverEnroll: No key recovery data exists for the user` | The end entity holds a certificate for which EJBCA has no key: typically one imported earlier under another name. | Not a failure: the key is reported as `AlreadyDelivered`. |
| `verify: recovered key does not match the source key: ...` | The key EJBCA handed back for the verification is not the source key. Nothing is delivered for it, and the end entity is locked again. | The key in AD CS is untouched. Find out what EJBCA holds for this end entity (`Get-EjbcaArchivedCertificate -Username <name>`); fix the cause and run again with `-Resume`. |
| `-AskForPassword: this process has no console to type the password into` | `-AskForPassword` was given where nobody can type (a scheduled task, a redirected input). Nothing was touched. | Give the password as a SecureString, made in the calling script: `-PfxPassword (ConvertTo-SecureString $secret -AsPlainText -Force)`. |
| `-PfxPassword was given as plain text ...` | A password was typed on the command line. Nothing was touched. | Give it as a SecureString, or let the script ask (`-AskForPassword`) - see section 6.2. |
| `worker: The module could not be loaded in this worker ...` | One of the parallel workers could not load the module, not even on a second try (rare). Nothing was done for the keys of that worker after their import. | They are `Failed` in the summary and in the journal. Run again with `-Resume`. |
| `no result: the worker that had this key ended before it was tried` | One of the parallel workers ended early. | The key counts as failed. Run again with `-Resume`; `-Sweep` shows anything the attempt left on EJBCA. |
| `EJBCA has '<name>' and its first 99 alternatives` | EJBCA has the planned name, and `-2` to `-100` too, for other end entities. | The key is skipped and reported as failed. Give it another name in the plan and run again with `-Resume`. |
| `AD CS (the archived key) did not answer (...); trying again (1 of 2)` | A call failed on the way (a dropped connection, a timeout). | Nothing to do when the next try goes through. Three in a row end the run with that error; `-Resume` continues. |
| `The process cannot access the file '...jsonl' because it is being used by another process` | Another program has the journal open without allowing writes (a viewer, a scanner). | Close that program. The run itself waits up to five seconds for such a reader. |
| The trust relationship for the SSL/TLS secure channel could not be established | This computer does not trust EJBCA's certificate. | Trust it - or, in a test environment, tick **Allow untrusted TLS** / give `-AllowUntrustedCertificate`. |
| A wizard does not start: `XAML parse failed: Cannot set unknown member 'System.Windows.Controls.TextBox.IsReadOnly'` | The package `PkiMigration-1.0.0-0c52742` or an older one, on Windows Server 2016 or 2019 with .NET Framework 4.8: the XAML reader of that combination cannot read `IsReadOnly` on a text box, and those packages had it in their windows. The wizards of this package do not use it. | Take this package (copying its `src\PkiMigration\Gui` is enough). If a wizard of this package does not start either, the message ends with the computer's .NET build in square brackets: report the message with it. |

---

## 11. How keys and passwords are handled

- **A migrated key is only ever in memory.** The tool reads and writes every keystore in its own code.
  No key object is created for it in Windows, so nothing is written to the profile of the operator:
  no key container, no key-container file.
- **Passwords.** In the bulk script and in the wizards, every keystore that goes to EJBCA and every end
  entity gets its own random password of 32 characters, which is never stored anywhere - also when you
  give a password of your own. Yours (`-PfxPassword`, as a SecureString) protects only the keystores
  delivered to a folder, and opens the keystore files of a plan.
- **Nothing of a key is kept longer than needed.** The keystore built from an archived key is zeroed and
  dropped from the script's memory as soon as its batch is imported into EJBCA - also for a key that is
  skipped afterwards; the run prints the count, and the journal says it per key (`KeystoreReleased`).
  What stays for the verification is the certificate (public) and the key's fingerprint, a SHA-256 hash
  that does not reveal the key. The key EJBCA hands back for the verification is zeroed after the
  comparison - its bytes and its numbers.
- **What zeroing does not reach.** The request that carries a batch of keystores to EJBCA is text - the
  keystores, still encrypted, with their passwords - and .NET gives no way to wipe a string: it stays in
  the process until the garbage collector frees it, at the latest when the process ends. A few short-lived
  working copies inside the keystore code (key bytes, password-derived bytes) are not zeroed yet either;
  `docs/security-and-data-handling.md` lists them.
- **What cannot be wiped.** A password handled as text is a .NET string, and .NET gives no way to wipe
  a string: it stays until the garbage collector takes it. So the tool takes a password of a person only
  as a SecureString (Windows keeps it encrypted while the process lives), and handles as text only what
  it cannot avoid: the random one-time passwords it makes itself (of no use afterwards), the password of
  keystore files of a plan (EJBCA has to receive it, inside TLS), and the password of the administrator
  certificate when that is given as a file (give its thumbprint instead, section 6.4). Whatever is still
  in memory belongs to the process and goes when the process ends.
- **`Invoke-PkiMigration` is the exception.** The single command works through keystore files and was left
  as it was: its `-PfxPassword` is text, and with `-RecoveredPfxDirectory` it is also the password of
  every end entity on EJBCA. The bulk script and the wizards are the ones to use.
- **The keystore that goes into EJBCA** exists only in memory, travels inside TLS and has a random
  password. It is written with OpenSSL's default protection (2,048 iterations), which is enough there
  because nobody can get hold of the file.
- **A keystore handed to a user** - the recovery wizard's, or a migration's with `-RecoveredPfxDirectory`
  - is protected like EJBCA protects its own keystores (AES-256-CBC, PBKDF2 with SHA-256, 51,200
  iterations; HMAC-SHA256 with 102,400). Windows, OpenSSL, Java and EJBCA all open it.
- **The KRA private keys** are used by Windows, through the KRA certificates in the store. They never
  leave the store.
- **Journals and reports never contain a password.** The password of a recovered keystore is shown
  once, on the result page or in `$r.Password`; delete the keystore after you handed it out.
- **EJBCA is authenticated** with the administrator's client certificate. `Allow untrusted TLS` /
  `-AllowUntrustedCertificate` only accepts the certificate EJBCA presents; use it in a test environment.

---

## 12. Command reference

The module is imported with `Import-Module .\src\PkiMigration\PkiMigration.psd1`. Every function has a
help text: `Get-Help <name> -Full`.

### Migrating

| Command | Role |
|---|---|
| `Invoke-PkiBulkMigration.ps1` (script) | A migration from the command line: reads the keys from AD CS or from keystore files, imports them into EJBCA, recovers and verifies each one; journal; `-Resume`; `-Sweep`. |
| `Test-PkiMigrationPreflight` | Read-only checks of everything a migration depends on. |
| `Get-AdcsIssuedCertificate` | Lists issued certificates from the CA database (to make a plan). |
| `Get-AdcsArchivedKey` | Reads one archived key from AD CS (the encrypted blob). |
| `Restore-AdcsArchivedKey` | Decrypts the blob with a KRA key and builds the keystore in memory. |
| `Import-EjbcaKeyRecoveryDataRest` | Imports keystores into EJBCA over the REST API. |
| `Resolve-EjbcaMigrationUsername` | The name a key goes under on EJBCA (the next free one when the name is taken). |
| `Get-EjbcaRecoveredKey` | Recovers a key from EJBCA once (the proof that EJBCA holds it), revokes the certificate EJBCA issues, and looks the original certificate up. |
| `Invoke-PkiMigration` | The same steps as the script, one key after the other, as a single command. An older interface: its `-PfxPassword` is text, and with `-RecoveredPfxDirectory` it is also the end entity's password on EJBCA (section 11). Prefer the script or the wizards. |
| `Test-EjbcaMigrationState` | The reconciliation: are the certificates on EJBCA? Read-only. |
| `Test-KeyMaterialMatch` | Compares two keys and two certificates. |
| `Invoke-PkiMigrationSweep` | Finds - and repairs on request - what an interrupted run left on EJBCA. |
| `Revoke-EjbcaIssuedCertificate` | Revokes certificates EJBCA issued for earlier recoveries of one end entity; never the original. |
| `Get-EjbcaPlaceholderCaProperties`, `New-EjbcaPlaceholderCa`, `Get-EjbcaPlaceholderCaCommand` | The placeholder CA: what to enter in EJBCA, creating it over the EJBCA command line, and the command for it. |
| `Test-EjbcaAuthorization` | May the administrator revoke on EJBCA? |
| `Test-EjbcaKeyRecovery` | Is key recovery enabled in EJBCA System Configuration (and is the administrator authorized for `/ra_functionality/keyrecovery`)? |
| `Test-EjbcaRestAvailability` | Is the REST certificate API switched on? |
| `Test-EjbcaRecoveryCertificate` | What does a recovery do with the certificate, for an end entity profile? |
| `Resolve-EjbcaTargetCa` | The EJBCA CA that has the source issuer DN. |

### Recovering

| Command | Role |
|---|---|
| `Find-EjbcaEndEntity`, `Get-EjbcaEndEntity` | Finds end entities by a part of their subject DN, or by name. |
| `Get-EjbcaArchivedCertificate` | The certificates of an end entity: the imported original told from those EJBCA issued itself. |
| `Get-EjbcaCertificateStatus`, `Revoke-EjbcaCertificate` | The status of a certificate on EJBCA; revoking one. |
| `Restore-EjbcaArchivedKey` | One recovery: the keystore with the original certificate and the key; the certificate EJBCA issues is revoked before anything is written; the end entity is locked; journal. |

### Both

| Command | Role |
|---|---|
| `Test-EjbcaConnection` | Is EJBCA reachable, which version? |
| `Resolve-ClientCertificate` | The administrator certificate, by thumbprint or from a `.pfx`. |
| `New-PkiMigrationJournal`, `Add-PkiMigrationJournalEntry`, `Get-PkiMigrationJournal`, `Get-PkiMigrationJournalTail` | The journal (JSON Lines). |
| `Clear-PkiMigrationTempArtifacts` | Removes journals, plans and run logs of old runs (those older than 24 hours). |
| `New-PkiMigrationRunPassword` | A random password. |
| `Test-PkiConsoleInput` | Can a password be typed unseen here? (What the script asks before `-AskForPassword`.) |
| `ConvertTo-PkiFullPath` | Makes a path given relative to the PowerShell location a full path (what every function does before it hands a path to .NET). |
| `Get-PfxKeyMaterial`, `New-PkiMigrationPlan`, `Get-AdcsCaServer`, `Get-AdcsCaCertificate`, `Get-AdcsArchivalTemplate`, `Get-AdcsKeyRecoveryAgentCertificate`, `Get-EjbcaCa`, `Get-EjbcaDeployment`, `Set-EjbcaEndEntityPassword`, `Lock-EjbcaEndEntity`, `Set-EjbcaKeyRecoveryState`, `Get-EjbcaEndEntityCertificate`, `Get-EjbcaCertificateBySerial`, `Get-EjbcaEndEntityProfile`, `Get-ClientCertificate`, `Get-EjbcaRestOffMessage`, `Import-EjbcaKeyRecoveryData`, `New-AdcsArchivedCertificate`, `Resolve-AdcsRequestRow` | The steps the ones above are made of. |
