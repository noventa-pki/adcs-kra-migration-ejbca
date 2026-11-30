# PkiMigration

Moves the **archived private keys of Microsoft AD CS into EJBCA**, and hands a migrated key out again when
somebody needs it back.

- Windows PowerShell 5.1; nothing to install.
- Two wizards (windows) and a script for the command line.
- A journal records every key: what was done, what was checked, and what failed.
- Verified with EJBCA Community Edition 9.6.3.
- A proof of concept: proven in a laboratory with real archived keys; not yet used in a production migration.
- MIT license (see the [license](LICENSE)).

## What it does

**Migration.** AD CS can archive the private keys of the certificates it issues (*key archival*). For every
certificate of a plan the tool:

1. reads the archived key from the CA, the way a Key Recovery Agent does;
2. builds a keystore (the certificate and the key) in memory and imports it into EJBCA over its REST API;
3. proves that EJBCA holds the key, by recovering it from EJBCA once and comparing it with the source key;
4. writes one journal record.

The certificate itself is not replaced: the original AD CS certificate is stored on the EJBCA end entity,
and a later recovery hands out exactly that certificate with its key.

**Recovery.** For a migrated certificate the tool takes the key out of EJBCA and writes a keystore (a
`.pfx` file) that holds the original certificate and the private key, nothing else.

## What it never does

- It changes nothing on AD CS: the CA database is read, no certificate is revoked there, no request altered.
- It never revokes the original certificate.
- It writes no keystore to disk during a migration. A keystore is written only where a recovery puts it, or
  when a migration is told to deliver keystores.
- It deletes nothing on EJBCA. A migration adds end entities; it does not change existing ones.

One thing to know: EJBCA issues a *new* certificate of its own around a key every time it hands the key out.
The tool treats that certificate as a by-product and revokes it right after each recovery, so nothing of
EJBCA's own stays usable. That is why a migration needs the right to revoke on EJBCA, unless you decide to
leave those certificates valid.

## Requirements

- **Computer:** Windows 10, Windows 11 or Windows Server 2016 or later, with Windows PowerShell 5.1
  (`powershell.exe`), able to reach the AD CS CA and EJBCA over the network. On Windows Server 2016 and
  2019 with .NET Framework 4.8, take a package newer than `PkiMigration-1.0.0-0c52742`: the wizards of that
  package and of every earlier one did not start there.
- **Account:** the Key Recovery Agent's. The KRA certificates with their private keys and the EJBCA
  administrator's client certificate belong in that account's personal certificate store; on AD CS the
  account needs the role of certificate manager.
- **EJBCA**, prepared once: key recovery switched on, an active CA whose subject DN is the subject DN of the
  AD CS CA, and the REST certificate API switched on. The migration wizard can create that CA, or lists what
  an EJBCA administrator has to enter.

The [user manual](USER-MANUAL.md) has all of this in detail (section 2).

## Start here

Unpack the package and work from its folder.

```powershell
# The migration wizard, run as the Key Recovery Agent
powershell -STA -ExecutionPolicy Bypass -File .\src\PkiMigration\Gui\MigrateWizard.ps1

# The recovery wizard, run as the EJBCA administrator
powershell -STA -ExecutionPolicy Bypass -File .\src\PkiMigration\Gui\RecoverWizard.ps1
```

From the command line, `scripts\Invoke-PkiBulkMigration.ps1` migrates a plan of certificates and the
module's commands recover one key. The [user manual](USER-MANUAL.md) shows both with samples (sections 6.2
and 7.2).

## What is in the package

```
README.md                              this page
USER-MANUAL.md                         the manual: what the tool does, what it needs, sample usage
LICENSE                                the MIT license
scripts\Invoke-PkiBulkMigration.ps1    a migration from the command line
src\PkiMigration\                      the PowerShell module "PkiMigration"
    PkiMigration.psd1, PkiMigration.psm1
    Private\, Public\                  the functions of the module
    Gui\MigrateWizard.ps1              the migration wizard (a window)
    Gui\RecoverWizard.ps1              the recovery wizard (a window)
```

Keep this layout: the scripts find each other by their place in it. The tests are not part of the package.

## License

MIT. The text is in the [license file](LICENSE).
