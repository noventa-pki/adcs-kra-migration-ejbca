@{
    RootModule        = 'PkiMigration.psm1'
    ModuleVersion     = '1.0.3'
    GUID              = 'b3f2c9a1-7d4e-4c1a-9f2b-0a1b2c3d4e5f'
    Author            = 'PKI Migration PoC'
    CompanyName       = 'n/a'
    Copyright         = '(c) 2026. MIT license - the copyright holder and the license text are in LICENSE at the root of the package.'
    Description       = 'Migrate Microsoft AD CS archived private keys into EJBCA CE, with recovery, verification and a journal.'
    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        'New-PkiMigrationPlan',
        'Get-AdcsIssuedCertificate',
        'Get-AdcsCaServer',
        'Get-AdcsArchivalTemplate',
        'Get-ClientCertificate',
        'Get-AdcsArchivedKey',
        'Restore-AdcsArchivedKey',
        'Get-AdcsCaCertificate',
        'New-AdcsArchivedCertificate',
        'Get-AdcsKeyRecoveryAgentCertificate',
        'Resolve-ClientCertificate',
        'Get-EjbcaDeployment',
        'Get-EjbcaCa',
        'Resolve-EjbcaTargetCa',
        'Get-EjbcaPlaceholderCaCommand',
        'Get-EjbcaPlaceholderCaProperties',
        'New-EjbcaPlaceholderCa',
        'Import-EjbcaKeyRecoveryData',
        'Import-EjbcaKeyRecoveryDataRest',
        'Test-EjbcaRestAvailability',
        'Set-EjbcaEndEntityPassword',
        'Lock-EjbcaEndEntity',
        'Set-EjbcaKeyRecoveryState',
        'Get-EjbcaRecoveredKey',
        'Find-EjbcaEndEntity',
        'Get-EjbcaEndEntity',
        'Get-EjbcaEndEntityProfile',
        'Get-EjbcaCertificateStatus',
        'Revoke-EjbcaCertificate',
        'Get-EjbcaArchivedCertificate',
        'Restore-EjbcaArchivedKey',
        'Test-EjbcaAuthorization',
        'Test-EjbcaKeyRecovery',
        'Test-EjbcaRecoveryCertificate',
        'Revoke-EjbcaIssuedCertificate',
        'Get-EjbcaEndEntityCertificate',
        'Get-EjbcaCertificateBySerial',
        'Test-EjbcaConnection',
        'Test-EjbcaMigrationState',
        'Test-PkiMigrationPreflight',
        'Test-KeyMaterialMatch',
        'Get-PfxKeyMaterial',
        'New-PkiMigrationJournal',
        'Add-PkiMigrationJournalEntry',
        'Get-PkiMigrationJournal',
        'Get-PkiMigrationJournalTail',
        'New-PkiMigrationRunPassword',
        'Test-PkiConsoleInput',
        'ConvertTo-PkiFullPath',
        'Clear-PkiMigrationTempArtifacts',
        'Invoke-PkiMigration',
        'Resolve-EjbcaMigrationUsername',
        'Invoke-PkiMigrationSweep',
        'Get-EjbcaRestOffMessage',
        'Resolve-AdcsRequestRow'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('PKI','ADCS','EJBCA','KeyRecovery','Migration')
            LicenseUri = 'https://opensource.org/license/mit'
            ProjectUri = ''
        }
    }
}
