<#
.SYNOPSIS
    XAML/WPF wizard that drives the AD CS -> EJBCA key migration and shows progress + outcome.
.DESCRIPTION
    Five steps over the PkiMigration module and Invoke-PkiBulkMigration.ps1:

      1. Source CA      - pick an AD CS CA (discovered from AD), list KRA certs (block if none).
      2. Target EJBCA   - EJBCA URL + pick a client certificate from the user store (ClientAuth EKU).
      3. Config check   - detect the EJBCA CAs over SOAP and match the source issuer DN; when no EJBCA CA
                          has it, create the placeholder CA: from here (EJBCA CLI), or in EJBCA itself by
                          an administrator - the wizard lists every property to enter there.
      4. Certificates   - list the source CA's certificates (archival templates), filter, multi-select.
      5. Summary / run  - review, dry-run or run, then the read-only reconciliation results.

    Run as:  powershell -STA -File MigrateWizard.ps1
    Self-test (headless parse):  powershell -STA -File MigrateWizard.ps1 -SelfTest
    Live source self-test:       powershell -STA -File MigrateWizard.ps1 -SelfTest -Preset p.json -LiveSources

    Detection is SOAP-only (EJBCA WS getAvailableCAs/getLastCAChain); the import is REST (bulk) when EJBCA has
    it switched on and, when it has not, the EJBCA command line through the access given on step 3.

    Every recovery makes EJBCA issue a certificate of its own around the key. It is a by-product nobody should
    use: the run revokes each one right after its recovery, the run grid shows it per key ("EJBCA cert
    revoked"), and a recovery whose revocation EJBCA refuses counts as a failed key. Step 3 says whether the
    administrator certificate may revoke at all, and a run is refused when it may not.

    The revocation can be unticked on the summary page, after a confirmation that says what stays valid. Such
    a run needs no right to revoke, and the certificates EJBCA issues STAY VALID: the run grid shows "left
    valid" per key, and the journal and the run log name every certificate with the command that revokes it.

    The source issuer DN (step 1) is what addresses the import on EJBCA: the keys go to the EJBCA CA
    whose subject DN equals it. It is the subject of the source CA's certificate, and the wizard fills it
    in as soon as the CA is chosen: from the CA's object in Active Directory, or else read from the CA's
    certificate itself (a configuration that was typed, or a listed CA whose object carries no
    certificate). It is typed by hand only when that certificate cannot be read: whenever the wizard filled
    it, the box is read-only. The "target CA" box
    (step 3) follows that DN and never writes it: every EJBCA CA is listed, only the one that can take
    these certificates (the DN, active, X.509) can be picked, the others are greyed with the reason.
    Without a source issuer DN nothing can be picked and no run starts: it has to be known from page
    1 - it cannot be picked from the EJBCA CAs.

    The wizard takes no password. It hands out no keystore, so there is nothing a password of a person
    could protect: every keystore a run sends to EJBCA, and every end entity, gets its own random
    one-time password, which is nowhere stored.

    How many keys are verified in parallel after the import is the operator's choice on the summary page
    (a whole number from 1 to 64, 6 unless changed; the bulk script's -WorkerCount). EJBCA's processors
    set the limit, not the computer the wizard runs on. A preset may name it (TxtWorkers).

    Which certificates are to be migrated (step 4) is kept by the wizard, not by the list on the page: a WPF
    list selects its rows one by one, ever more slowly (minutes for 35,000 rows, the window dead meanwhile),
    so the list only shows what the wizard picked. With the window shown and a long list, a modal progress
    window is on top while the list is loaded from AD CS and while Select all runs; Cancel ends either.
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$ModulePath,
    [string]$ScriptPath,
    [string]$Preset,
    [switch]$LiveSources,
    [switch]$AutoRun,
    # With -AutoRun: also press Re-run afterwards and wait for that second, real migration.
    [switch]$AutoRunRerun,
    [int]$AutoRunCount = 0,
    [switch]$ReconcileOnly,
    [string]$Preview,
    # Build the window and everything behind it but do not show it (used by the unit tests).
    [switch]$NoShow
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ModulePath) { $ModulePath = Join-Path (Split-Path -Parent $here) 'PkiMigration.psd1' }
if (-not $ScriptPath) { $ScriptPath = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $here))) 'scripts\Invoke-PkiBulkMigration.ps1' }

$XAML = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="AD CS to EJBCA Key Migration" Height="780" Width="1100"
        Background="#F4F6FB" FontFamily="Segoe UI" TextOptions.TextFormattingMode="Display"
        SnapsToDevicePixels="True">
  <Window.Resources>
    <Style x:Key="BaseButton" TargetType="Button">
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Padding" Value="12,6"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="SnapsToDevicePixels" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" CornerRadius="6" Background="{TemplateBinding Background}"
                    BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center" Margin="{TemplateBinding Padding}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.88"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.72"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.40"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource BaseButton}">
      <Setter Property="Background" Value="#2563EB"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderThickness" Value="0"/>
    </Style>
    <Style x:Key="SecondaryButton" TargetType="Button" BasedOn="{StaticResource BaseButton}">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#1F2937"/>
      <Setter Property="BorderBrush" Value="#C7D2E0"/>
      <Setter Property="BorderThickness" Value="1"/>
    </Style>
    <Style x:Key="ChipStyle" TargetType="Border">
      <Setter Property="CornerRadius" Value="13"/>
      <Setter Property="Padding" Value="12,5"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Background" Value="#EEF1F6"/>
    </Style>
    <Style x:Key="ChipTextStyle" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="Foreground" Value="#94A3B8"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/>
      <Setter Property="CornerRadius" Value="10"/>
      <Setter Property="BorderBrush" Value="#E3E8F0"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="16,14"/>
    </Style>
    <Style x:Key="FieldLabel" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#475569"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Foreground" Value="#64748B"/>
      <Setter Property="Margin" Value="0,3,0,0"/>
    </Style>
    <Style x:Key="ScrollPageButton" TargetType="RepeatButton">
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template">
        <Setter.Value><ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate></Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="ScrollThumbStyle" TargetType="Thumb">
      <Setter Property="Focusable" Value="False"/>
      <Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Thumb">
            <Border x:Name="bd" Background="#C7D2E0" CornerRadius="4" Margin="2"/>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="#94A3B8"/></Trigger>
              <Trigger Property="IsDragging" Value="True"><Setter TargetName="bd" Property="Background" Value="#64748B"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ScrollBar">
      <Setter Property="Width" Value="11"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Grid Background="{TemplateBinding Background}">
              <Track x:Name="PART_Track" IsDirectionReversed="True">
                <Track.DecreaseRepeatButton><RepeatButton Command="ScrollBar.PageUpCommand" Style="{StaticResource ScrollPageButton}"/></Track.DecreaseRepeatButton>
                <Track.Thumb><Thumb Style="{StaticResource ScrollThumbStyle}"/></Track.Thumb>
                <Track.IncreaseRepeatButton><RepeatButton Command="ScrollBar.PageDownCommand" Style="{StaticResource ScrollPageButton}"/></Track.IncreaseRepeatButton>
              </Track>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
          <Setter Property="Width" Value="Auto"/>
          <Setter Property="Height" Value="11"/>
          <Setter Property="Template">
            <Setter.Value>
              <ControlTemplate TargetType="ScrollBar">
                <Grid Background="{TemplateBinding Background}">
                  <Track x:Name="PART_Track" Orientation="Horizontal" IsDirectionReversed="False">
                    <Track.DecreaseRepeatButton><RepeatButton Command="ScrollBar.PageLeftCommand" Style="{StaticResource ScrollPageButton}"/></Track.DecreaseRepeatButton>
                    <Track.Thumb><Thumb Style="{StaticResource ScrollThumbStyle}"/></Track.Thumb>
                    <Track.IncreaseRepeatButton><RepeatButton Command="ScrollBar.PageRightCommand" Style="{StaticResource ScrollPageButton}"/></Track.IncreaseRepeatButton>
                  </Track>
                </Grid>
              </ControlTemplate>
            </Setter.Value>
          </Setter>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="CellStyle" TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Foreground" Value="#1F2937"/>
    </Style>
    <Style x:Key="RowStyle" TargetType="DataGridRow">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#1F2937"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#F1F5F9"/></Trigger>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="#DBEAFE"/><Setter Property="Foreground" Value="#1E3A8A"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="HeaderStyle" TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#F8FAFC"/>
      <Setter Property="Foreground" Value="#475569"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="Padding" Value="10,7"/>
      <Setter Property="BorderBrush" Value="#E2E8F0"/>
      <Setter Property="BorderThickness" Value="0,0,0,1"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
    </Style>
    <Style x:Key="ProgressStyle" TargetType="ProgressBar">
      <Setter Property="Height" Value="8"/>
      <Setter Property="Background" Value="#E8EEF6"/>
      <Setter Property="Foreground" Value="#2563EB"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ProgressBar">
            <Grid>
              <Border Background="{TemplateBinding Background}" CornerRadius="4"/>
              <Border x:Name="PART_Track"/>
              <Border x:Name="PART_Indicator" Background="{TemplateBinding Foreground}" CornerRadius="4" HorizontalAlignment="Left"/>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C7D2E0"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Foreground" Value="#1F2937"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="MinHeight" Value="30"/>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C7D2E0"/>
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Padding" Value="8,5"/>
      <Setter Property="MinHeight" Value="30"/>
    </Style>
    <Style TargetType="CheckBox">
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Foreground" Value="#1F2937"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
    </Style>
    <Style x:Key="InfoBox" TargetType="TextBox">
      <Setter Property="Background" Value="#F8FAFC"/>
      <Setter Property="BorderBrush" Value="#E2E8F0"/>
      <Setter Property="FontFamily" Value="Consolas"/>
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="Foreground" Value="#334155"/>
      <Setter Property="Padding" Value="10,8"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="VerticalContentAlignment" Value="Top"/>
      <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#E3E8F0"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="RowHeight" Value="27"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/>
      <Setter Property="HorizontalGridLinesBrush" Value="#EDF1F7"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="RowHeaderWidth" Value="0"/>
      <Setter Property="ColumnHeaderStyle" Value="{StaticResource HeaderStyle}"/>
      <Setter Property="CellStyle" Value="{StaticResource CellStyle}"/>
      <Setter Property="RowStyle" Value="{StaticResource RowStyle}"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserDeleteRows" Value="False"/>
      <Setter Property="CanUserResizeRows" Value="False"/>
    </Style>
  </Window.Resources>
  <DockPanel>
    <!-- header -->
    <Border DockPanel.Dock="Top" Padding="20,14">
      <Border.Background>
        <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
          <GradientStop Color="#1B3A8F" Offset="0"/>
          <GradientStop Color="#2563EB" Offset="0.6"/>
          <GradientStop Color="#3B82F6" Offset="1"/>
        </LinearGradientBrush>
      </Border.Background>
      <StackPanel>
        <TextBlock Text="AD CS to EJBCA Key Migration" Foreground="White" FontSize="18" FontWeight="SemiBold"/>
        <TextBlock Text="Recover Microsoft AD CS archived keys and escrow them into EJBCA - SOAP detection, REST bulk import"
                   Foreground="#D8E5FF" FontSize="11.5" Margin="0,3,0,0"/>
      </StackPanel>
    </Border>
    <!-- step chips -->
    <Border DockPanel.Dock="Top" Background="White" BorderBrush="#E3E8F0" BorderThickness="0,0,0,1" Padding="16,10">
      <StackPanel Orientation="Horizontal">
        <Border Name="Chip1" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText1" Style="{StaticResource ChipTextStyle}" Text="1 Source CA"/></Border>
        <Border Name="Chip2" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText2" Style="{StaticResource ChipTextStyle}" Text="2 Target EJBCA"/></Border>
        <Border Name="Chip3" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText3" Style="{StaticResource ChipTextStyle}" Text="3 Configuration"/></Border>
        <Border Name="Chip4" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText4" Style="{StaticResource ChipTextStyle}" Text="4 Certificates"/></Border>
        <Border Name="Chip5" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText5" Style="{StaticResource ChipTextStyle}" Text="5 Summary"/></Border>
        <Border Name="Chip6" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText6" Style="{StaticResource ChipTextStyle}" Text="Run"/></Border>
        <Border Name="Chip7" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText7" Style="{StaticResource ChipTextStyle}" Text="Results"/></Border>
      </StackPanel>
    </Border>
    <!-- status -->
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="#E3E8F0" BorderThickness="0,1,0,0" Padding="16,7">
      <TextBlock Name="StatusText" Text="Ready" Foreground="#64748B" FontSize="12"/>
    </Border>
    <!-- body -->
    <Border DockPanel.Dock="Bottom" Padding="16,12,16,10">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button Name="BtnBack"   Content="Back"   Style="{StaticResource SecondaryButton}" Width="96" Margin="0,0,8,0"/>
        <Button Name="BtnNext"   Content="Next"   Style="{StaticResource PrimaryButton}"   Width="96"/>
        <Button Name="BtnRun"    Content="Run"    Style="{StaticResource PrimaryButton}"   Width="96" Visibility="Collapsed" Margin="8,0,0,0"/>
        <Button Name="BtnRerun"  Content="Re-run" Style="{StaticResource SecondaryButton}" Width="96" Visibility="Collapsed" Margin="8,0,0,0"/>
        <Button Name="BtnCancel" Content="Cancel" Style="{StaticResource SecondaryButton}" Width="96" Visibility="Collapsed" Margin="8,0,0,0"/>
        <Button Name="BtnResults" Content="Results" Style="{StaticResource SecondaryButton}" Width="96" Visibility="Collapsed" Margin="8,0,0,0"/>
      </StackPanel>
    </Border>
    <Grid Margin="16,14,16,4">
      <Border Style="{StaticResource Card}">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Margin="0,0,0,12">
            <TextBlock Name="StepTitle" FontSize="15" FontWeight="SemiBold" Foreground="#1F2937" Text="1. Source CA"/>
            <TextBlock Name="StepHint" Style="{StaticResource Hint}" Text=""/>
          </StackPanel>
          <Grid Grid.Row="1">
            <!-- Step 1 -->
            <Grid Name="Step1">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <TextBlock Style="{StaticResource FieldLabel}" Text="AD CERTIFICATION AUTHORITY (PICK A DISCOVERED CA OR TYPE ONE MANUALLY)"/>
                <StackPanel Orientation="Horizontal">
                  <ComboBox Name="CmbSourceCa" Width="560" IsEditable="True" IsTextSearchEnabled="False"/>
                  <Button Name="BtnDiscoverCa" Content="Discover CAs" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                </StackPanel>
                <TextBlock Name="TxtCaInfo" Style="{StaticResource Hint}" Text=""/>
                <!-- the source issuer DN: read from the chosen CA's certificate by the wizard, and read-only then (Update-IssuerDnBox); it can be typed only when that certificate could not be read -->
                <TextBlock Style="{StaticResource FieldLabel}" Text="SOURCE ISSUER DN (READ FROM THE CA CERTIFICATE - MUST MATCH AN EJBCA CA)" Margin="0,12,0,0"/>
                <TextBox Name="TxtIssuerDn" Width="560" HorizontalAlignment="Left"/>
                <StackPanel Orientation="Horizontal" Margin="0,14,0,0">
                  <TextBlock Style="{StaticResource FieldLabel}" Text="KRA CERTIFICATES IN THE USER STORE (CURRENTUSER\MY)" Margin="0,0,0,0" VerticalAlignment="Center"/>
                  <Button Name="BtnLoadKra" Content="Refresh" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0" Padding="10,3"/>
                </StackPanel>
              </StackPanel>
              <DataGrid Grid.Row="1" Name="GridKra" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,8,0,0"
                        MinHeight="90" MaxHeight="200" VerticalAlignment="Top">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Subject" Binding="{Binding Subject}" Width="*" MinWidth="260"/>
                  <DataGridTextColumn Header="Thumbprint" Binding="{Binding Thumbprint}" Width="320"/>
                  <DataGridTextColumn Header="NotAfter" Binding="{Binding NotAfter}" Width="150"/>
                </DataGrid.Columns>
              </DataGrid>
            </Grid>
            <!-- Step 2 -->
            <Grid Name="Step2" Visibility="Collapsed">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <TextBlock Style="{StaticResource FieldLabel}" Text="EJBCA URL"/>
                <TextBox Name="TxtBaseUri" Width="380" HorizontalAlignment="Left" Text="https://ejbca:8443"/>
                <TextBlock Style="{StaticResource FieldLabel}" Text="CLIENT CERTIFICATE (CURRENTUSER\MY, CLIENTAUTH EKU)" Margin="0,12,0,4"/>
                <StackPanel Orientation="Horizontal">
                  <TextBox Name="TxtCertFilter" Width="380" Text=""/>
                  <Button Name="BtnLoadClientCerts" Content="Refresh" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0" Padding="10,3"/>
                  <CheckBox Name="ChkUntrusted" Content="Allow untrusted TLS" Margin="14,0,0,0"/>
                </StackPanel>
              </StackPanel>
              <DataGrid Grid.Row="1" Name="GridClientCert" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,10,0,0" SelectionMode="Single">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Subject" Binding="{Binding Subject}" Width="*" MinWidth="260"/>
                  <DataGridTextColumn Header="Issuer" Binding="{Binding Issuer}" Width="300"/>
                  <DataGridTextColumn Header="Thumbprint" Binding="{Binding Thumbprint}" Width="300"/>
                  <DataGridTextColumn Header="NotAfter" Binding="{Binding NotAfter}" Width="150"/>
                </DataGrid.Columns>
              </DataGrid>
            </Grid>
            <!-- Step 3 -->
            <Grid Name="Step3" Visibility="Collapsed">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <!-- the upper part can be taller than the window (the placeholder panel, the command-line access, the
                   property list): it scrolls then, and the info box keeps its share of the page -->
              <ScrollViewer Name="Step3Top" Grid.Row="0" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <Button Name="BtnCheckConfig" Content="Check EJBCA / detect target CA" Style="{StaticResource PrimaryButton}"/>
                </StackPanel>
                <TextBlock Style="{StaticResource FieldLabel}" Text="TARGET CA (DETECTED ON EJBCA; THE ONE WITH THE SOURCE ISSUER DN IS SELECTED)" Margin="0,14,0,4"/>
                <!-- the box reports, it does not decide: only a CA that can take the source CA's certificates can be
                     picked (Eligible on the item: same issuer DN, active, X.509); the others stay listed, greyed, with the reason -->
                <StackPanel Orientation="Horizontal">
                  <ComboBox Name="CmbTargetCa" Width="660" DisplayMemberPath="Display"
                            ToolTip="The EJBCA CA that will take the keys: it must have the source issuer DN of page 1, be active and be an X.509 CA. The others are listed greyed, with the reason. The source issuer DN is never changed from here.">
                    <ComboBox.ItemContainerStyle>
                      <Style TargetType="ComboBoxItem">
                        <Setter Property="IsEnabled" Value="{Binding Eligible}"/>
                        <Style.Triggers>
                          <Trigger Property="IsEnabled" Value="False">
                            <Setter Property="Foreground" Value="#94A3B8"/>
                          </Trigger>
                        </Style.Triggers>
                      </Style>
                    </ComboBox.ItemContainerStyle>
                  </ComboBox>
                </StackPanel>
                <TextBlock Style="{StaticResource FieldLabel}" Text="TARGET CA NAME (USED FOR THE END-ENTITY PASSWORD / RECOVERY)" Margin="0,12,0,4"/>
                <TextBox Name="TxtCaName" Width="340" HorizontalAlignment="Left"/>
                <!-- the profile the keys are imported with: its "Reuse old certificate" decides whether a recovery issues a certificate -->
                <TextBlock Style="{StaticResource FieldLabel}" Text="END ENTITY PROFILE ON EJBCA (THE KEYS ARE IMPORTED WITH IT)" Margin="0,12,0,4"/>
                <TextBox Name="TxtEeProfile" Width="340" HorizontalAlignment="Left" Text="EMPTY" ToolTip="Its setting 'Reuse old certificate' (Key recoverable) decides what a recovery does: off - EJBCA issues a certificate of its own, which the run revokes right away; on - EJBCA hands the original certificate back and issues nothing, but only when its CA is the CA that signed the source certificates (with a placeholder CA it refuses every recovery)."/>
                <!-- shown when the last check found no EJBCA CA with the source issuer DN, or that the source
                     issuer DN is not known at all (the headline says which; the creation part is then hidden) -->
                <StackPanel Name="PanelPlaceholderCa" Visibility="Collapsed" Margin="0,14,0,0">
                  <TextBlock Name="TxtPlaceholderHeadline" Style="{StaticResource FieldLabel}" Foreground="#B45309" TextWrapping="Wrap"
                             Text="NO EJBCA CA HAS THE SOURCE ISSUER DN. NOTHING CAN BE MIGRATED UNTIL EJBCA HAS AN ACTIVE CA UNDER EXACTLY THAT DN: THE PLACEHOLDER CA."/>
                  <TextBlock Name="TxtPlaceholderHint" Style="{StaticResource Hint}" TextWrapping="Wrap" Margin="0,4,0,0"
                             Text="EJBCA creates it under that DN with a key of its own: the source CA's key is never needed, and nothing it signs chains to the real CA. It is created from here over the EJBCA command line (the web service and REST cannot: Community Edition), or by an administrator in EJBCA itself - the properties are the same either way."/>
                  <StackPanel Name="PanelPlaceholderFields" Orientation="Horizontal" Margin="0,8,0,0">
                    <TextBlock Style="{StaticResource FieldLabel}" Text="CA NAME" VerticalAlignment="Center"/>
                    <TextBox Name="TxtPlaceholderCaName" Width="220" Margin="6,0,0,0"/>
                    <TextBlock Style="{StaticResource FieldLabel}" Text="KEY" Margin="12,0,0,0" VerticalAlignment="Center"/>
                    <ComboBox Name="CmbPlaceholderKeySize" Width="90" Margin="6,0,0,0"/>
                    <TextBlock Style="{StaticResource FieldLabel}" Text="VALIDITY (YEARS - EVERY RECOVERY ISSUES A CERTIFICATE)" Margin="12,0,0,0" VerticalAlignment="Center"/>
                    <TextBox Name="TxtPlaceholderYears" Width="40" Margin="6,0,0,0" Text="10"/>
                  </StackPanel>
                  <TextBlock Name="TxtPlaceholderWho" Style="{StaticResource FieldLabel}" Text="WHO CREATES IT?" Margin="0,10,0,4"/>
                  <RadioButton Name="RbPlaceholderFromWizard" GroupName="PlaceholderHow"
                               Content="From this wizard - over the EJBCA command line; the access below has to be filled in"/>
                  <RadioButton Name="RbPlaceholderInEjbca" GroupName="PlaceholderHow" Margin="0,4,0,0"
                               Content="In EJBCA itself, by an EJBCA administrator - everything to enter is listed here"/>
                  <StackPanel Name="PanelPlaceholderButtons" Orientation="Horizontal" Margin="0,10,0,0">
                    <Button Name="BtnCreatePlaceholderCa" Content="Create placeholder CA on EJBCA..." Style="{StaticResource PrimaryButton}"/>
                    <Button Name="BtnCopyPlaceholderProperties" Content="Copy the properties" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                    <Button Name="BtnCopyPlaceholderCaCommand" Content="Copy the ejbca.sh command" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                  </StackPanel>
                  <!-- the manual way: what has to be entered in EJBCA's Admin Web (Get-EjbcaPlaceholderCaProperties):
                       the token with its key pair on the left, the CA on the right -->
                  <StackPanel Name="PanelPlaceholderProperties" Visibility="Collapsed" Margin="0,8,0,0">
                    <Grid>
                      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                      <TextBox Grid.Column="0" Name="TxtPlaceholderPropertiesToken" Width="410" Height="228" FontFamily="Consolas" FontSize="11"
                               TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                               Background="#0B1220" Foreground="#D7E2F0" Padding="10,8"/>
                      <TextBox Grid.Column="1" Name="TxtPlaceholderProperties" Margin="6,0,0,0" Height="228" FontFamily="Consolas" FontSize="11"
                               TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"
                               Background="#0B1220" Foreground="#D7E2F0" Padding="10,8"/>
                    </Grid>
                    <TextBlock Style="{StaticResource Hint}" TextWrapping="Wrap" Margin="0,6,0,0"
                               Text="Then press 'Check EJBCA / detect target CA' again: the wizard finds the new CA by the source issuer DN, and Run becomes possible. Keep the token's authentication code with the CA's records: it is needed whenever the token is not activated automatically."/>
                  </StackPanel>
                </StackPanel>
                <!-- always on this page: for the CA status (is the target CA active?) and to create the placeholder CA from here.
                     NOT for the import: keys go in over REST, and when that API is off the wizard asks for it to be switched on -->
                <Expander Name="ExpCliAccess" IsExpanded="False" Margin="0,10,0,0"
                          Header="EJBCA command-line access (optional) - to read whether the target CA is active, and to create the placeholder CA from here">
                  <StackPanel Margin="0,6,0,0">
                    <StackPanel Orientation="Horizontal">
                      <TextBlock Style="{StaticResource FieldLabel}" Text="HOST" VerticalAlignment="Center"/>
                      <TextBox Name="TxtCliHost" Width="150" Margin="6,0,0,0"/>
                      <TextBlock Style="{StaticResource FieldLabel}" Text="USER" Margin="10,0,0,0" VerticalAlignment="Center"/>
                      <TextBox Name="TxtCliUser" Width="90" Margin="6,0,0,0"/>
                      <TextBlock Style="{StaticResource FieldLabel}" Text="KEY FILE" Margin="10,0,0,0" VerticalAlignment="Center"/>
                      <TextBox Name="TxtCliKeyFile" Width="330" Margin="6,0,0,0"/>
                    </StackPanel>
                    <StackPanel Orientation="Horizontal" Margin="0,6,0,0">
                      <CheckBox Name="ChkCliSudo" Content="sudo"/>
                      <TextBlock Style="{StaticResource FieldLabel}" Text="CONTAINER (OPTIONAL: DETECTED WHEN EMPTY)" Margin="12,0,0,0" VerticalAlignment="Center"/>
                      <TextBox Name="TxtCliContainer" Width="150" Margin="6,0,0,0"/>
                      <TextBlock Style="{StaticResource FieldLabel}" Text="EJBCA.SH (DETECTED WHEN EMPTY)" Margin="10,0,0,0" VerticalAlignment="Center"/>
                      <TextBox Name="TxtCliPath" Width="200" Margin="6,0,0,0"/>
                    </StackPanel>
                    <TextBlock Style="{StaticResource Hint}" TextWrapping="Wrap" Margin="0,6,0,0"
                               Text="Keys are imported over EJBCA's REST certificate API - the command line is not used for that. Whether EJBCA runs in a container or directly on the host is found from the host; name the container or the path only if that fails."/>
                  </StackPanel>
                </Expander>
              </StackPanel>
              </ScrollViewer>
              <TextBox Grid.Row="1" Name="TxtConfigInfo" Style="{StaticResource InfoBox}" Margin="0,12,0,0" MinHeight="150"
                       TextWrapping="Wrap" VerticalScrollBarVisibility="Auto"/>
            </Grid>
            <!-- Step 4 -->
            <Grid Name="Step4" Visibility="Collapsed">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <StackPanel Orientation="Horizontal">
                  <TextBlock Style="{StaticResource FieldLabel}" Text="TEMPLATE" VerticalAlignment="Center" Margin="0,0,0,0"/>
                  <ComboBox Name="CmbTemplate" Width="260" Margin="8,0,0,0"/>
                  <TextBlock Style="{StaticResource FieldLabel}" Text="FILTER" VerticalAlignment="Center" Margin="18,0,0,0"/>
                  <TextBox Name="TxtDnFilter" Width="220" Margin="8,0,0,0"
                           ToolTip="Matches Subject, UPN, Requester, or Serial (certificates with an empty Subject are shown and searchable)."/>
                  <Button Name="BtnLoadCerts" Content="Load" Style="{StaticResource PrimaryButton}" Margin="10,0,0,0"/>
                  <Button Name="BtnSelectAll" Content="Select all" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"
                          ToolTip="Every certificate in the list. Clicking a row selects only that row, Ctrl+click adds or removes a row, Shift+click adds a range."/>
                  <Button Name="BtnClearSelection" Content="Clear selection" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                </StackPanel>
                <TextBlock Name="TxtCertInfo" Style="{StaticResource Hint}" Text="" Margin="0,10,0,0"/>
              </StackPanel>
              <DataGrid Grid.Row="1" Name="GridCerts" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,8,0,0"
                        SelectionMode="Extended" SelectionUnit="FullRow">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Serial" Binding="{Binding SerialNumber}" Width="250"/>
                  <DataGridTextColumn Header="Subject" Binding="{Binding Subject}" Width="*" MinWidth="180"/>
                  <DataGridTextColumn Header="UPN" Binding="{Binding UPN}" Width="190"/>
                  <DataGridTextColumn Header="Requester" Binding="{Binding RequesterName}" Width="160"/>
                  <DataGridTextColumn Header="NotBefore" Binding="{Binding NotBefore}" Width="140"/>
                  <DataGridTextColumn Header="NotAfter" Binding="{Binding NotAfter}" Width="140"/>
                </DataGrid.Columns>
              </DataGrid>
            </Grid>
            <!-- Step 5 summary -->
            <ScrollViewer Name="Step5" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
              <StackPanel>
                <TextBox Name="TxtSummary" Style="{StaticResource InfoBox}" Height="330" TextWrapping="Wrap"/>
                <CheckBox Name="ChkRevoke" Content="Revoke the certificates EJBCA issues during the run (nothing of EJBCA's own stays usable)" IsChecked="True" Margin="0,12,0,0"/>
                <CheckBox Name="ChkDryRun" Content="Dry run (read-only checks of EJBCA, the target CA and the source certificates; nothing is imported)" Margin="0,8,0,0"/>
                <!-- how many keys are verified in parallel after the import (the bulk script's -WorkerCount): EJBCA's processors, not this computer's, set the limit -->
                <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
                  <TextBlock Style="{StaticResource FieldLabel}" Text="KEYS CHECKED IN PARALLEL AFTER THE IMPORT" VerticalAlignment="Center"/>
                  <TextBox Name="TxtWorkers" Width="44" Margin="10,0,0,0" Text="6" MaxLength="2" VerticalContentAlignment="Center"
                           ToolTip="How many keys the run verifies at the same time: a whole number from 1 to 64. More is faster until EJBCA's processors are full."/>
                  <TextBlock Style="{StaticResource Hint}" VerticalAlignment="Center" Margin="8,0,0,0" Text="workers (1 to 64)"/>
                </StackPanel>
                <!-- a run that was interrupted (the wizard closed, the machine went down) can leave a certificate of EJBCA's valid and an
                     end entity re-armed: this looks for that, for the selected certificates, and repairs it only after a confirmation -->
                <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
                  <Button Name="BtnSweep" Content="Check EJBCA for what an interrupted run left..." Style="{StaticResource SecondaryButton}"/>
                  <TextBlock Name="TxtSweepHint" Style="{StaticResource Hint}" VerticalAlignment="Center" Margin="10,0,0,0"
                             Text="Finds certificates EJBCA issued for a recovery and never revoked, and end entities left re-armed, for the selected certificates - and asks before repairing them."/>
                </StackPanel>
                <!-- the run of an earlier wizard session that did not end: its certificates can be taken over (then swept or run again) -->
                <StackPanel Name="PanelUnfinishedRun" Orientation="Horizontal" Visibility="Collapsed" Margin="0,10,0,0">
                  <Button Name="BtnUnfinishedRun" Content="Take over its certificates" Style="{StaticResource SecondaryButton}"/>
                  <TextBlock Name="TxtUnfinishedRun" Style="{StaticResource Hint}" TextWrapping="Wrap" MaxWidth="760" VerticalAlignment="Center" Margin="10,0,0,0"/>
                </StackPanel>
              </StackPanel>
            </ScrollViewer>
            <!-- Run -->
            <Grid Name="StepRun" Visibility="Collapsed">
              <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="130"/>
              </Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <StackPanel Orientation="Horizontal">
                  <TextBlock Name="RunCounts" Text="0 / 0" FontWeight="SemiBold" FontSize="14" Foreground="#1E3A8A" VerticalAlignment="Center"/>
                  <ProgressBar Name="RunBar" Width="560" Margin="12,0,0,0" Minimum="0" Maximum="100" Style="{StaticResource ProgressStyle}"/>
                  <TextBlock Name="RunRate" Margin="12,0,0,0" Foreground="#64748B" FontSize="12" VerticalAlignment="Center" Text=""/>
                </StackPanel>
                <!-- how long the run still needs (Get-RunEstimate): made whenever the bar is moved (Update-RunEta) -->
                <TextBlock Name="RunEta" Margin="0,8,0,0" Foreground="#1E3A8A" FontWeight="SemiBold" FontSize="12.5" Text="" TextWrapping="Wrap"
                           ToolTip="From what the run has shown so far: the keys still to be read from AD CS at the pace of the ones read, the checks batch by batch at the pace of the keys finished. It is an estimate: it is made again at every tick of the run, and in the last few per cent it is a little too short (the last keys are checked by fewer workers)."/>
              </StackPanel>
              <TextBlock Grid.Row="1" Name="RunMethod" Margin="0,8,0,0" Foreground="#64748B" FontSize="11.5" Text=""/>
              <DataGrid Grid.Row="2" Name="GridKeys" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,8,0,0">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="User" Binding="{Binding EjbcaUsername}" Width="240"/>
                  <DataGridTextColumn Header="Planned as" Binding="{Binding PlannedName}" Width="150"/>
                  <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="120"/>
                  <DataGridTextColumn Header="Verified" Binding="{Binding KeyVerified}" Width="80"/>
                  <DataGridTextColumn Header="EJBCA cert revoked" Binding="{Binding IssuedCertificateRevoked}" Width="130"/>
                  <DataGridTextColumn Header="Error" Binding="{Binding Error}" Width="*" MinWidth="260"/>
                </DataGrid.Columns>
              </DataGrid>
              <TextBox Grid.Row="3" Name="RunLog" FontFamily="Consolas" FontSize="11.5"
                       Background="#0B1220" Foreground="#D7E2F0" BorderBrush="#0B1220" Padding="10,8"
                       VerticalContentAlignment="Top" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
            </Grid>
            <!-- Results -->
            <ScrollViewer Name="StepResults" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
              <StackPanel>
                <TextBlock Name="ResultSummary" FontWeight="SemiBold" FontSize="14" Foreground="#1E3A8A"/>
                <DataGrid Name="GridState" AutoGenerateColumns="False" IsReadOnly="True" Height="380" Margin="0,10,0,0">
                  <DataGrid.Columns>
                    <DataGridTextColumn Header="User" Binding="{Binding EjbcaUsername}" Width="230"/>
                    <DataGridTextColumn Header="Serial" Binding="{Binding SerialNumber}" Width="300"/>
                    <DataGridTextColumn Header="Verdict" Binding="{Binding Verdict}" Width="150"/>
                    <DataGridTextColumn Header="Reason" Binding="{Binding Reason}" Width="*" MinWidth="320"/>
                  </DataGrid.Columns>
                </DataGrid>
                <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
                  <Button Name="BtnExport" Content="Export report..." Style="{StaticResource SecondaryButton}"/>
                  <Button Name="BtnVerify" Content="Run reconciliation" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                </StackPanel>
              </StackPanel>
            </ScrollViewer>
          </Grid>
        </Grid>
      </Border>
    </Grid>
  </DockPanel>
</Window>
'@

# Every type the XAML names (elements and the types the styles are for) is initialised before the XAML is read.
# The styles are read before the first element of their type exists. A style that sets a property with a plain
# string makes WPF look that property up on the type that owns it, and on Windows Server 2016/2019 with .NET
# Framework 4.8 the reader refuses the property from then on when that lookup came before the owning type was
# initialised ("Cannot set unknown member 'System.Windows.Controls.TextBox.IsReadOnly'": its owner is the
# internal TextEditor, which no text box had initialised yet). On 4.8.1 (Windows 11, Server 2025) it parses
# either way. Having every type initialised first is the known workaround for that reader defect.
$script:xamlTypes = New-Object 'System.Collections.Generic.List[string]'
$script:xamlNamespaces = foreach ($asm in @([Windows.Controls.TextBox].Assembly, [Windows.Media.Visual].Assembly, [Windows.DependencyObject].Assembly)) {
    foreach ($a in $asm.GetCustomAttributes([System.Windows.Markup.XmlnsDefinitionAttribute], $false)) {
        if ($a.XmlNamespace -eq 'http://schemas.microsoft.com/winfx/2006/xaml/presentation') { [pscustomobject]@{ Assembly = $asm; ClrNamespace = $a.ClrNamespace } }
    }
}
$xamlTypeNames = @([regex]::Matches($XAML, '<([A-Za-z_]\w*)') | ForEach-Object { $_.Groups[1].Value }) +
    @([regex]::Matches($XAML, 'TargetType="(?:\{x:Type )?([A-Za-z_]\w*)') | ForEach-Object { $_.Groups[1].Value })
foreach ($name in @($xamlTypeNames | Select-Object -Unique)) {
    foreach ($ns in $script:xamlNamespaces) {
        $type = $ns.Assembly.GetType($ns.ClrNamespace + '.' + $name, $false)
        if ($type) {
            try { [System.Runtime.CompilerServices.RuntimeHelpers]::RunClassConstructor($type.TypeHandle); $script:xamlTypes.Add($type.FullName) } catch { }
            break
        }
    }
}

# A parse failure names the computer's .NET build: what the reader accepts depends on it.
try { $window = [Windows.Markup.XamlReader]::Parse($XAML) }
catch {
    $e = $_.Exception; while ($e.InnerException) { $e = $e.InnerException }
    $build = ''
    try {
        $release = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release
        $build = ' [this computer: .NET Framework release key {0}, WPF {1}]' -f $release, [Diagnostics.FileVersionInfo]::GetVersionInfo([Windows.Controls.Control].Assembly.Location).FileVersion
    } catch { }
    Write-Error "XAML parse failed: $($e.Message)$build"; exit 2
}

$required = 'StepTitle','StepHint','StatusText','Step1','Step2','Step3','Step4','Step5','StepRun','StepResults',
    'CmbSourceCa','BtnDiscoverCa','TxtCaInfo','TxtIssuerDn','BtnLoadKra','GridKra',
    'TxtBaseUri','TxtCertFilter','BtnLoadClientCerts','ChkUntrusted','GridClientCert',
    'BtnCheckConfig','CmbTargetCa','TxtCaName','TxtEeProfile','TxtConfigInfo',
    'PanelPlaceholderCa','TxtPlaceholderHeadline','TxtPlaceholderHint','PanelPlaceholderFields','TxtPlaceholderCaName','CmbPlaceholderKeySize','TxtPlaceholderYears','Step3Top',
    'TxtPlaceholderWho','PanelPlaceholderButtons','RbPlaceholderFromWizard','RbPlaceholderInEjbca','PanelPlaceholderProperties','TxtPlaceholderPropertiesToken','TxtPlaceholderProperties','BtnCopyPlaceholderProperties',
    'ExpCliAccess','TxtCliHost','TxtCliUser','TxtCliKeyFile','ChkCliSudo','TxtCliContainer','TxtCliPath',
    'BtnCreatePlaceholderCa','BtnCopyPlaceholderCaCommand',
    'CmbTemplate','TxtDnFilter','BtnLoadCerts','BtnSelectAll','BtnClearSelection','TxtCertInfo','GridCerts',
    'TxtSummary','ChkRevoke','ChkDryRun','TxtWorkers','BtnSweep','TxtSweepHint','PanelUnfinishedRun','BtnUnfinishedRun','TxtUnfinishedRun',
    'RunCounts','RunBar','RunRate','RunEta','RunMethod','GridKeys','RunLog',
    'ResultSummary','GridState','BtnExport','BtnVerify','BtnBack','BtnNext','BtnRun','BtnRerun','BtnCancel','BtnResults',
    'Chip1','Chip2','Chip3','Chip4','Chip5','Chip6','Chip7',
    'ChipText1','ChipText2','ChipText3','ChipText4','ChipText5','ChipText6','ChipText7'
foreach ($n in $required) { if (-not $window.FindName($n)) { Write-Error "Missing control '$n'."; exit 3 } }

function C([string]$name) { $window.FindName($name) }

# Read-only comes from here, never from the XAML: neither an IsReadOnly attribute on a text box nor a setter
# in a style for text boxes. With IsReadOnly in the XAML, Windows Server 2016/2019 with .NET Framework 4.8
# stop with "Cannot set unknown member 'System.Windows.Controls.TextBox.IsReadOnly'"; 4.8.1 (Windows 11,
# Server 2025) parses it. The InfoBox style used to make its text boxes read-only - now this does.
$script:readOnlyBoxes = 'TxtConfigInfo', 'TxtSummary', 'TxtPlaceholderPropertiesToken', 'TxtPlaceholderProperties', 'RunLog'
foreach ($n in $script:readOnlyBoxes) { (C $n).IsReadOnly = $true }

# What the placeholder panel says when no EJBCA CA has the source issuer DN (the page's own text; it is put
# back after the panel said that the source issuer DN is not known).
$script:placeholderHeadlineDefault = [string](C 'TxtPlaceholderHeadline').Text
$script:placeholderHintDefault = [string](C 'TxtPlaceholderHint').Text

# Optional preset: map control names to values; combo selections are applied after their list loads.
$script:presetCombo = @{}
$script:presetValues = @{}
$presetApplied = 0
if ($Preset -and (Test-Path -LiteralPath $Preset)) {
    $p = Get-Content -LiteralPath $Preset -Raw | ConvertFrom-Json
    foreach ($prop in $p.PSObject.Properties) {
        $ctrl = $window.FindName($prop.Name)
        if (-not $ctrl) { $script:presetValues[$prop.Name] = [string]$prop.Value; continue }
        if ($ctrl -is [System.Windows.Controls.PasswordBox]) { $ctrl.Password = [string]$prop.Value }
        elseif ($ctrl -is [System.Windows.Controls.ComboBox]) { $script:presetCombo[$prop.Name] = [string]$prop.Value }
        elseif ($ctrl -is [System.Windows.Controls.Primitives.ToggleButton]) { $ctrl.IsChecked = [bool]$prop.Value }
        elseif ($ctrl.PSObject.Properties['Text']) { $ctrl.Text = [string]$prop.Value }
        $presetApplied++
    }
}

# A preset selection is applied whenever its list (re)loads. With -Once it is dropped after the first
# match: re-running an explicit action (Check EJBCA) must not throw away a selection made since.
function Select-PresetCombo([string]$name, [string]$matchProp, [switch]$Once) {
    if (-not $script:presetCombo.ContainsKey($name)) { return }
    $want = $script:presetCombo[$name]
    foreach ($item in (C $name).Items) {
        $v = if ($matchProp) { [string]$item.$matchProp } else { [string]$item }
        if ($v -eq $want -or [string]$item -eq $want) {
            (C $name).SelectedItem = $item
            if ($Once) { [void]$script:presetCombo.Remove($name) }
            return
        }
    }
}

# The placeholder CA's key sizes. A preset selection is applied now that the list exists.
foreach ($k in 2048, 3072, 4096) { [void](C 'CmbPlaceholderKeySize').Items.Add($k) }
Select-PresetCombo 'CmbPlaceholderKeySize' $null -Once
if (-not (C 'CmbPlaceholderKeySize').SelectedItem) { (C 'CmbPlaceholderKeySize').SelectedIndex = 0 }

if ($SelfTest) {
    Write-Output ("SELFTEST OK: parsed XAML with {0} controls" -f $required.Count)
    $notReadOnly = @($script:readOnlyBoxes | Where-Object { -not (C $_).IsReadOnly })
    if ($notReadOnly.Count) { Write-Error "Text box(es) meant to be read-only are not: $($notReadOnly -join ', ')"; exit 5 }
    Write-Output ("SELFTEST OK: {0} text box(es) read-only, set from code" -f $script:readOnlyBoxes.Count)
    Write-Output ("SELFTEST OK: {0} XAML type(s) initialised before the XAML was read" -f $script:xamlTypes.Count)
    Write-Output ("ModulePath = {0} (exists={1})" -f $ModulePath, (Test-Path -LiteralPath $ModulePath))
    Write-Output ("ScriptPath = {0} (exists={1})" -f $ScriptPath, (Test-Path -LiteralPath $ScriptPath))
    if ($Preset) { Write-Output ("Preset     = {0} (applied {1})" -f $Preset, $presetApplied) }
    if ($LiveSources) {
        Import-Module $ModulePath -Force
        $pv = if ($Preset) { Get-Content -LiteralPath $Preset -Raw | ConvertFrom-Json } else { $null }
        $cas = @(Get-AdcsCaServer)
        Write-Output ("LiveSources: AD CAs = {0}" -f $cas.Count)
        foreach ($c in $cas) { Write-Output ("  CA {0} | {1} | {2}" -f $c.CaName, $c.Config, $c.SubjectDn) }
        $tpl = @(Get-AdcsArchivalTemplate | Where-Object Archive)
        Write-Output ("LiveSources: archival templates = {0}" -f $tpl.Count)
        foreach ($t in $tpl) { Write-Output ("  TPL {0}" -f $t.Name) }
        $kra = @(Get-AdcsKeyRecoveryAgentCertificate -StoreLocation CurrentUser)
        Write-Output ("LiveSources: KRA certs = {0}" -f $kra.Count)
        $cc = @(Get-ClientCertificate)
        Write-Output ("LiveSources: client certs = {0}" -f $cc.Count)
        if ($pv -and $pv.TxtBaseUri -and $pv.ClientThumbprint) {
            try {
                $cert = Resolve-ClientCertificate -Thumbprint $pv.ClientThumbprint -RequirePrivateKey
                $ecas = @(Get-EjbcaCa -BaseUri $pv.TxtBaseUri -ClientCertificate $cert -AllowUntrustedCertificate)
                Write-Output ("LiveSources: EJBCA CAs = {0}" -f $ecas.Count)
                foreach ($e in $ecas) { Write-Output ("  ECA {0}" -f $e.Name) }
            } catch { Write-Output ("LiveSources: EJBCA CA check failed: $($_.Exception.Message)") }
        }
    }
    exit 0
}

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    Write-Error 'Run with: powershell -STA -File MigrateWizard.ps1'; exit 4
}

Import-Module $ModulePath -Force

$steps = @('Step1', 'Step2', 'Step3', 'Step4', 'Step5', 'StepRun', 'StepResults')
$titles = @('1. Source CA', '2. Target EJBCA', '3. Configuration check', '4. Certificates to migrate', '5. Summary', 'Running', 'Results')
$hints = @(
    'Pick the source AD CS CA (discovered from Active Directory) and confirm a KRA certificate is available.',
    'Enter the EJBCA URL and select the client certificate used to authenticate against EJBCA.',
    'Detect the EJBCA CAs over SOAP and check that one of them has the source issuer DN.',
    'Choose the archival template, filter the list, then select the certificates whose keys to migrate.',
    'Review the plan, dry-run it (read-only checks) or run it, then see the read-only reconciliation.',
    'Migrating: progress per key is read from the run journal.',
    'Read-only reconciliation of the migrated keys against EJBCA.'
)

# --- state ----------------------------------------------------------------------
$script:step = 0
$script:kraOk = $false
$script:selected = @()                 # serials of the current selection (refreshed by Build-Summary)
# Page 4's selection is kept HERE, not in the grid: a WPF list selects its rows one by one and a row costs more
# the more are selected already (measured 2026-11-29: 0.9 s for 4,000 rows, 20 s for 16,000, two minutes for
# 33,000 - in a DataGrid as in a ListView; the window is dead meanwhile). The grid only shows what is picked.
$script:certRows = $null               # the rows of page 4's list, in the order they were loaded
$script:certTemplate = $null           # ... loaded for this template ('*' is every template)
$script:certEmptySubjectCount = 0      # how many of $script:certRows have an empty Subject (computed once on load)
$script:picked = (New-Object 'System.Collections.Generic.HashSet[string]')     # the picked serial numbers
$script:selectedList = (New-Object 'System.Collections.Generic.List[string]')  # the same, in the order of the list
$script:selectedAt = (New-Object 'System.Collections.Generic.List[int]')         # ... and their places in the list
$script:loadIndexOf = (New-Object 'System.Collections.Generic.Dictionary[string,int]')   # a serial number's place in the list
$script:pickedVersion = 0              # counts every change of the selection (what is derived from it is cached by it)
$script:selectedFromVersion = -1       # $script:selected was read from the list at this value of that counter
$script:selectedVersion = 0            # counts every new $script:selected (the keys are kept per version)
$script:runSerialsVersion = 0          # ... and every new $script:runSerials
$script:serialsKeyCache = @{}
$script:realizedCertRows = (New-Object 'System.Collections.Generic.HashSet[object]')   # the rows of the grid that exist on screen
$script:pickAnchor = $null             # where a Shift+click starts its range (the last row clicked)
$script:gridGesture = $null            # the click or key the grid's own selection event belongs to
$script:syncingPicks = $false          # the wizard itself changes the grid's selection now: not the operator's doing
$script:pickedBrush = (New-Object System.Windows.Media.SolidColorBrush([System.Windows.Media.Color]::FromRgb(0xDC, 0xE8, 0xF8)))
$script:progressCancel = $false        # Cancel on the progress window
$script:progressCancelAfterChunks = -1 # the tests cancel after this many chunks (-1: nobody does)
$script:loadRunspace = $null           # the runspace that reads the certificate list of AD CS (made when the window is shown)
$script:loadInBackground = $false      # the tests: the list is read on that runspace although no window is shown
$script:progressCancelAfterMs = -1     # the tests cancel the loading of the list after this many ms (-1: nobody does)
$script:progressDone = $false          # the progress window was closed because the work ended - not by Cancel
$script:priorCheck = $null              # what a key's check took in the last run that ended without failure (@{ Workers; SecondsPerKey }): the
                                       # estimate of the time left uses it while a new run is still reading the keys from AD CS
$script:run = $null                    # the child of the current/last run: PS, Handle, Total, Started
$script:runSerials = @()               # the selection that run was started with
$script:runDone = $false               # the child has ended
$script:runFailed = $false             # ... with an error, a non-zero exit code or failed keys
$script:runStatus = 'Done'             # status-bar text to restore once the run's reconciliation is over
$script:runKey = $null                 # the inputs of the last run: selection + target
$script:runKeyCompleted = $false       # ... and whether it ended without failure
$script:runPlan = $null
$script:runLogPath = $null
$script:runInfo = @()
$script:journal = $null
$script:journalOffset = 0              # how far the run journal has been read (bytes)
$script:seen = @{}                     # one grid row per key, by EJBCA username
$script:finished = @{}                # the keys with a final record (the progress counter follows these)
$script:logRows = New-Object System.Collections.Generic.List[object]
$script:issuerByUsername = @{}         # issuer DN per key as the run recorded it
$script:dry = $null                    # a dry run in flight: PS, Handle
$script:dryReport = @()                # its result lines ...
$script:dryKey = $null                 # ... and the inputs they belong to
$script:dryRevokeOn = $null            # ... and whether the revocation was ticked when they were made
$script:caCreate = $null               # a placeholder CA being created in the background: PS, Handle, Spec, Command
$script:caLogPath = $null              # the log of the last creation attempt
$script:placeholderCaNameDefault = ''  # the CA name the wizard proposed (replaced when the source CA changes)
$script:clipboardText = $null          # what the wizard last put on the clipboard (the tests read this)
$script:confirmOverride = $null        # the tests answer the confirmation with this instead of the dialog
$script:keepIssuedConfirmOverride = $null   # ... and the one about leaving EJBCA's certificates valid (Confirm-KeepIssuedCertificates)
$script:recon = $null                  # a reconciliation in flight
$script:resultsReady = $false          # a reconciliation has been started (the results page is reachable)
$script:caList = $null                 # EJBCA CAs of the last config check: Key, List
$script:keyRecovery = $null            # ... and whether key recovery is enabled on EJBCA: Key, Result
$script:revokeRight = $null            # ... and whether the certificate may revoke: Key, Allowed
$script:recoveryCertificate = $null    # ... and what a recovery does with the certificate (Test-EjbcaRecoveryCertificate): Key, IssuerDn, Profile, Result
$script:archivalTemplates = @{}        # archival templates from AD, keyed by Name (carries Oid/SchemaVersion/DatabaseValue)
$script:settingTargetBox = $false      # the target CA box is being filled by the wizard: its change is not the operator's pick
$script:eligibleTarget = $null         # the item of that box that can be the target (what an impossible pick falls back to)
$script:checkedIssuerDn = $null        # the source issuer DN as the last config check saw it
$script:recoveryLine = $null           # the info box's "Recovery cert" line as the last check wrote it
$script:caStatusNote = $null           # why the status of the target CA could not be read over the command line (or $null)
$script:issuerDnUnknown = $false       # the placeholder panel is shown because the source issuer DN is not known
$script:caByConfig = @{}               # discovered source CAs, by configuration
$script:certsCaConfig = $null          # the CA configuration the step-4 list was loaded from
$script:issuerDnSource = $null         # 'typed', or the CA configuration the issuer DN was filled from
$script:issuerDnCa = $null             # the CA configuration the issuer DN belongs to: read from it, or typed for it
$script:issuerDnUnreadable = @{}       # CA configurations whose certificate could not be read (and why); not tried
                                       # again until the CA list is loaded anew (a CA that does not answer blocks
                                       # for about twenty seconds)
$script:issuerDnRead = @{}             # the subject read from a CA's certificate, by CA configuration (until the
                                       # CA list is loaded anew): switching back to that CA asks nothing
$script:loadingCas = $false            # the CA list is being rebuilt: the box's selection events are not followed
$script:settingIssuerDn = $false
$script:issuerDnReadonlyBrush = (New-Object System.Windows.Media.SolidColorBrush([System.Windows.Media.Color]::FromRgb(0xEE, 0xF1, 0xF6)))   # the DN box, while the wizard filled it
if ((C 'TxtIssuerDn').Text) {
    # (from a preset) the operator's DN for the CA the preset names, when it names one
    $script:issuerDnSource = 'typed'
    $script:issuerDnCa = if ($script:presetCombo.ContainsKey('CmbSourceCa')) { $script:presetCombo['CmbSourceCa'] }
                         elseif ($script:presetValues.ContainsKey('TxtCaConfig')) { $script:presetValues['TxtCaConfig'] } else { $null }
}
$script:restOff = $null                 # EJBCA's REST certificate API as the last config check found it OFF: Key, Message (a run needs it)
$script:restAlertOverride = $null       # the tests are told of the message box with this instead of showing it
$script:usernameBySerial = @{}          # the username a key really went under, by serial number: another one when EJBCA had the planned name
$script:sweep = $null                   # a sweep in flight: PS, Handle, Repair, Serials (Invoke-PkiMigrationSweep on the selection)
$script:sweepReport = @()               # the lines of the last sweep report, and the inputs they belong to ...
$script:sweepKey = $null
$script:sweepConfirmOverride = $null    # the tests answer "repair?" with this instead of the dialog
$script:sweepParallel = 8               # how many runspaces do the lookups of a sweep
$script:unfinishedRuns = @()            # runs of earlier wizard sessions that did not end (Find-UnfinishedRuns)
$script:takeover = $null                # the one of them whose certificates were taken over: its serials are the selection now

# --- navigation -----------------------------------------------------------------
function Show-Step([int]$i) {
    $script:step = [Math]::Max(0, [Math]::Min($i, $steps.Count - 1))
    for ($k = 0; $k -lt $steps.Count; $k++) { (C $steps[$k]).Visibility = if ($k -eq $script:step) { 'Visible' } else { 'Collapsed' } }
    (C 'StepTitle').Text = $titles[$script:step]
    (C 'StepHint').Text = $hints[$script:step]
    # step chips: done / active / pending
    for ($k = 0; $k -lt $steps.Count; $k++) {
        $chip = C ('Chip' + ($k + 1))
        $txt = C ('ChipText' + ($k + 1))
        if ($k -lt $script:step) { $chip.Background = '#E4EDFB'; $txt.Foreground = '#2563EB'; $txt.FontWeight = 'Normal' }
        elseif ($k -eq $script:step) { $chip.Background = '#2563EB'; $txt.Foreground = 'White'; $txt.FontWeight = 'SemiBold' }
        else { $chip.Background = '#EEF1F6'; $txt.Foreground = '#94A3B8'; $txt.FontWeight = 'Normal' }
    }
    (C 'BtnBack').IsEnabled = $script:step -gt 0
    (C 'BtnNext').Visibility = if ($script:step -lt 4) { 'Visible' } else { 'Collapsed' }
    (C 'BtnRun').Visibility = if ($script:step -eq 4) { 'Visible' } else { 'Collapsed' }
    # Cancel belongs to the live run page; Results to any step but the results page, once results exist;
    # Re-run to the summary page only - it starts a migration, so it must not sit under the cursor elsewhere.
    (C 'BtnRerun').Visibility = 'Collapsed'
    (C 'BtnCancel').Visibility = if ($script:step -eq 5 -and $script:run -and -not $script:runDone) { 'Visible' } else { 'Collapsed' }
    (C 'BtnResults').Visibility = if ($script:resultsReady -and $script:step -ne 6) { 'Visible' } else { 'Collapsed' }
    # step 3's placeholder panel follows the verdict of the last check for the current inputs
    if ($script:step -eq 2) { Update-PlaceholderCaPanel; Update-Step3Layout }
    # entering step 4: populate templates and certificates, and again whenever the source CA changed
    if ($script:step -eq 3 -and ((C 'CmbTemplate').Items.Count -eq 0 -or $script:certsCaConfig -ne [string](C 'CmbSourceCa').Text)) {
        try { Load-Templates } catch { }
        try { Load-Certs } catch { (C 'TxtCertInfo').Text = "ERROR: $($_.Exception.Message)" }
    }
    if ($script:step -eq 4) {
        Build-Summary
        Set-SummaryStatus
    }
}
function Update-NextEnabled {
    (C 'BtnNext').IsEnabled = if ($script:step -eq 0) { $script:kraOk } else { $true }
}
function Go-ToStep([int]$i) {
    # Navigation rules: the input steps are free, the run page needs a started run and the results
    # need a reconciliation. This is what keeps a finished run reachable after going back.
    if ($i -eq 6 -and -not $script:resultsReady) { (C 'StatusText').Text = 'Results are available once a run has been reconciled.'; return }
    if ($i -eq 5 -and -not $script:run) { (C 'StatusText').Text = 'The run page is only available once a run has started.'; return }
    Show-Step $i
    Update-NextEnabled
}

# --- what a run depends on -------------------------------------------------------
function Get-UniqueValues([object[]]$Values) {
    # Select-Object -Unique is quadratic (seconds for a few thousand rows): a HashSet is not
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($v in $Values) {
        $s = [string]$v
        if ($s -and $set.Add($s)) { $out.Add($s) }
    }
    , $out.ToArray()
}
function ConvertTo-WizardSerialKey([string]$Serial) {
    # A serial number as a key: hex digits only, without leading zeros, upper-case (the CA database view, the
    # certificates and the journal spell a serial number differently).
    ([string]$Serial -replace '[^0-9A-Fa-f]', '').TrimStart('0').ToUpperInvariant()
}
function Get-TargetKey {
    # Identifies the EJBCA target the wizard is pointed at right now.
    $sel = (C 'GridClientCert').SelectedItem
    (@([string](C 'TxtBaseUri').Text, $(if ($sel) { [string]$sel.Thumbprint } else { '' }), [string][bool](C 'ChkUntrusted').IsChecked) |
        ForEach-Object { $_.Trim().ToLowerInvariant() }) -join '|'
}
function Join-Serials($Serials, $Version, [string]$Slot) {
    # The serials of a selection as one string, for a key - in the order of the list. Kept for the version of
    # the selection it was made from: a key is asked for several times for the same selection (the summary,
    # the buttons), and 33,000 serials take a tenth of a second each time.
    $kept = $script:serialsKeyCache[$Slot]
    if ($kept -and $kept.Version -eq $Version) { return $kept.Key }
    $key = (@($Serials) -join "`n")
    $script:serialsKeyCache[$Slot] = @{ Version = $Version; Key = $key }
    return $key
}
function Get-RunKey {
    # Everything a run depends on: the selected serials AND the target they are migrated to. A
    # "completed set" is recognised by this, so pointing at another EJBCA is a different run.
    $issuer = ([string](C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim().ToLowerInvariant()
    (Get-TargetKey) + '|' + $issuer + '|' + ([string](C 'TxtCaName').Text).Trim().ToLowerInvariant() + "`n" +
        (Join-Serials $script:selected $script:selectedVersion 'run')
}
function Get-RunWorkers {
    # What the box for the parallel checks holds: a whole number from 1 to 64, or $null when it is not one
    $t = ([string](C 'TxtWorkers').Text).Trim()
    $n = 0
    if ($t -match '^[0-9]{1,3}$' -and [int]::TryParse($t, [ref]$n) -and $n -ge 1 -and $n -le 64) { return $n }
    return $null
}
function Update-RunButtons {
    # Run is disabled - and Re-run offered on the summary page - only when the CURRENT inputs are
    # exactly those of the last run AND that run ended without a failure. Any change to the selection
    # or to the target re-enables Run; so does a failed run, which is precisely what needs a plain Run.
    $same = $script:runKeyCompleted -and ($script:runKey -eq (Get-RunKey))
    (C 'BtnRun').IsEnabled = (-not $same) -and ($null -eq $script:dry)
    (C 'BtnRerun').Visibility = if ($same -and $script:step -eq 4 -and $null -eq $script:dry) { 'Visible' } else { 'Collapsed' }
    return $same
}
function Set-SummaryStatus {
    $same = Update-RunButtons
    $done = 'These certificates were already migrated to this target in the last run - press Re-run to repeat it, or change the selection or the target.'
    if ($same) { (C 'StatusText').Text = $done }
    elseif ((C 'StatusText').Text -eq $done) { (C 'StatusText').Text = 'Ready' }
}

# --- Step 1: source CA + KRA certs ----------------------------------------------
function Update-IssuerDnBox {
    # Read-only whenever the wizard filled the box - from the CA's object in Active Directory or from the CA's
    # certificate: the subject of the chosen CA's certificate is a fact, not a choice (Marek, 2026-11-29).
    # It can be typed only when the wizard could not read that certificate, or when a preset named a DN.
    $box = C 'TxtIssuerDn'
    $locked = [bool]($script:issuerDnSource -and $script:issuerDnSource -ne 'typed')
    $box.IsReadOnly = $locked
    $box.Background = if ($locked) { $script:issuerDnReadonlyBrush } else { [System.Windows.Media.Brushes]::White }
    $box.ToolTip = if ($locked) {
        'Read from the certificate of the chosen CA: its subject is a fact, not a choice, so the box cannot be typed into. It can be typed only when that certificate could not be read.'
    } else {
        'The subject of the chosen CA''s certificate, exactly as EJBCA shows it. The wizard reads it itself whenever it can; type it here only when it says the certificate could not be read.'
    }
}
function Set-IssuerDn([string]$Text, [string]$Source) {
    # The single writer of the issuer DN box, so that its own updates can be told from the user's typing.
    $script:settingIssuerDn = $true
    try { (C 'TxtIssuerDn').Text = $Text } finally { $script:settingIssuerDn = $false }
    $script:issuerDnSource = $Source
    # the DN belongs to the CA it was read from; one "typed" (a run taken over) to the CA in the box now
    $script:issuerDnCa = if ($Source -eq 'typed') { [string](C 'CmbSourceCa').Text } else { $Source }
    Update-IssuerDnBox
}
function Load-SourceCas {
    # One editable field holding the CA configuration (host\CAName). The items ARE the configurations,
    # so the edit box always shows exactly the value that will be used (with DisplayMemberPath WPF
    # would show the item's display text instead and silently break the value).
    # While the list is rebuilt, the box's own selection events are not followed (they would settle the
    # issuer DN for whatever text is in the box in between); it is settled once, at the end.
    $script:loadingCas = $true
    try {
        $script:caByConfig = @{}
        $cas = @(Get-AdcsCaServer)
        (C 'CmbSourceCa').Items.Clear()
        foreach ($ca in $cas) {
            $script:caByConfig[[string]$ca.Config] = $ca
            [void](C 'CmbSourceCa').Items.Add([string]$ca.Config)
        }
        Select-PresetCombo 'CmbSourceCa' $null
        if (-not (C 'CmbSourceCa').SelectedItem -and $script:presetValues.ContainsKey('TxtCaConfig') -and $script:presetValues['TxtCaConfig']) {
            # legacy preset key: holds the CA configuration
            $want = $script:presetValues['TxtCaConfig']
            $hit = @((C 'CmbSourceCa').Items | Where-Object { [string]$_ -eq [string]$want })
            if ($hit.Count -gt 0) { (C 'CmbSourceCa').SelectedItem = $hit[0] } else { (C 'CmbSourceCa').Text = $want }
        }
        if (-not (C 'CmbSourceCa').SelectedItem -and (C 'CmbSourceCa').Items.Count -gt 0) { (C 'CmbSourceCa').SelectedIndex = 0 }
    } finally { $script:loadingCas = $false }
    $script:issuerDnUnreadable = @{}                # every CA may be asked again
    $script:issuerDnRead = @{}
    # A DN the wizard filled is established anew from this discovery (Active Directory may have changed, or
    # the operator may have corrected the list); one typed by hand stays.
    if ($script:issuerDnSource -and $script:issuerDnSource -ne 'typed') { Set-IssuerDn '' $null }
    Update-CaInfo
    (C 'StatusText').Text = "Discovered $($cas.Count) AD CS CA(s)"
}
function Update-CaInfo {
    # Runs when a CA is picked from the list and whenever the CA box loses the focus: the source issuer DN is
    # settled for the CA in the box right here, not first when page 4 is entered.
    # -Config: the configuration to settle for. The selection event passes the selected item, because at that
    # moment the editable text of the box still shows the PREVIOUS configuration (WPF updates it only after
    # the event): read from the text, the DN lagged one pick behind (seen on 712, 2026-11-29).
    param([string]$Config)
    if ($script:loadingCas) { return }
    $txt = if ($PSBoundParameters.ContainsKey('Config')) { $Config } else { [string](C 'CmbSourceCa').Text }
    $ca = if ($script:caByConfig -and $script:caByConfig.ContainsKey($txt)) { $script:caByConfig[$txt] } else { $null }
    if ($ca) {
        if ($ca.SubjectDn) {
            (C 'TxtCaInfo').Text = "Discovered CA: {0}  [{1}]  issuer {2}" -f $ca.CaName, $ca.Source, $ca.SubjectDn
            Set-IssuerDn ((($ca.SubjectDn -replace ',\s+', ',').Trim())) $txt
        } else {
            # Listed, but Active Directory's object carries no certificate: the CA itself is asked
            $why = Update-IssuerDnFromCa -Quiet -Config $txt
            $dn = (C 'TxtIssuerDn').Text.Trim()
            (C 'TxtCaInfo').Text = "Discovered CA: {0}  [{1}]  issuer {2}" -f $ca.CaName, $ca.Source, $(if ($dn) { $dn } else { "(not known: $why)" })
        }
    } else {
        $why = Update-IssuerDnFromCa -Quiet -Config $txt
        if ($why) {
            (C 'TxtCaInfo').Text = "Manual CA configuration (not from the discovered list). $why Enter the source issuer DN by hand: the subject of that CA's certificate, as EJBCA shows it."
        } elseif ((C 'TxtIssuerDn').Text.Trim()) {
            (C 'TxtCaInfo').Text = "Manual CA configuration (not from the discovered list). Source issuer DN: $((C 'TxtIssuerDn').Text.Trim())"
        } else {
            (C 'TxtCaInfo').Text = 'Manual CA configuration (not from the discovered list).'
        }
    }
    Sync-TargetCaToIssuer
}
function Update-IssuerDnFromCa {
    # The subject of the source CA's certificate is the source issuer DN. Whenever the discovery did not
    # bring it - a typed configuration, or a listed CA whose Active Directory object carries no certificate -
    # the CA itself is asked for its certificate (the documented certificate-services call). That is done as
    # soon as the CA is chosen and whenever the CA box loses the focus, and once more before the certificate
    # list is loaded (Marek, 2026-11-29: the box stayed empty on page 1 until page 4 was entered).
    # The DN always belongs to the CA in the box: one typed by hand is kept for THAT CA; one that belongs to
    # another CA is replaced - or cleared when the new CA's certificate cannot be read. A certificate is read
    # once per CA (remembered until the CA list is loaded anew), and a CA whose certificate could not be read
    # is not asked again until then.
    # Returns what is wrong when the CA's certificate could not be read, else $null; says it in the hint line
    # of page 1 unless -Quiet is given (the caller then writes that line).
    # -Config: the CA to settle for (default: the text of the CA box; the selection event passes the item).
    param([switch]$Quiet, [string]$Config)
    $cfg = if ($PSBoundParameters.ContainsKey('Config')) { $Config } else { [string](C 'CmbSourceCa').Text }
    if (-not $cfg) { return $null }
    if ($script:issuerDnSource -eq 'typed' -and $script:issuerDnCa -eq $cfg) { return $null }      # typed by hand for this CA
    if ($script:issuerDnRead.ContainsKey($cfg)) {                                                 # read before: not again
        Set-IssuerDn $script:issuerDnRead[$cfg] $cfg
        return $null
    }
    if ((C 'TxtIssuerDn').Text.Trim()) { Set-IssuerDn '' $cfg }                                   # another CA's: never carried along
    $cert = $null
    if (-not $script:issuerDnUnreadable.ContainsKey($cfg)) {
        try { $cert = Get-AdcsCaCertificate -CaConfig $cfg -ErrorAction Stop; $script:issuerDnRead[$cfg] = $cert.SubjectDn } catch { $script:issuerDnUnreadable[$cfg] = $_.Exception.Message }
    }
    if ($cert) {
        Set-IssuerDn $cert.SubjectDn $cfg
        if (-not $Quiet) { (C 'TxtCaInfo').Text = "Source issuer DN read from the CA certificate of '$cfg': $($cert.SubjectDn)" }
        return $null
    }
    $why = "The CA certificate of '$cfg' could not be read ($($script:issuerDnUnreadable[$cfg]))."
    if (-not (C 'TxtIssuerDn').Text.Trim() -and $script:issuerDnSource -eq $cfg) { Set-IssuerDn '' $null }   # nothing is known here: the box takes what the operator types
    if (-not $Quiet) { (C 'TxtCaInfo').Text = "$why Enter the source issuer DN by hand: the subject of that CA's certificate, as EJBCA shows it." }
    return $why
}
function Get-SourceIssuerDn {
    # The source issuer DN as everything uses it (page 1; the address of the import and of the recovery)
    ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
}
function Test-TargetChecked {
    # Whether a config check was made for exactly the EJBCA and the certificate the wizard is pointed at now
    [bool]($script:caList -and $script:caList.Key -eq (Get-TargetKey))
}
function Sync-TargetCaToIssuer {
    # The source issuer DN (page 1) changed: the target CA box, what the info box says about it and the
    # placeholder panel follow - against the CAs of the last config check, without the network.
    Update-PlaceholderCaPanel
    Update-TargetCaBox
    Update-ConfigInfo
}
function Update-TargetCaBox {
    # The box follows the source issuer DN, never the other way round. Every CA of the last check is
    # listed; only one that can take these certificates can be picked - it has the source issuer DN, it is
    # active and it is an X.509 CA, the rule of Resolve-EjbcaTargetCa, which is also what the "Target match"
    # line says - and the others say why they cannot. The one CA that can be picked is selected.
    if (-not (Test-TargetChecked)) { return }
    $issuer = Get-SourceIssuerDn
    $elig = @{}
    if ($issuer) { foreach ($c in (Resolve-EjbcaTargetCa -IssuerDn $issuer -Ca $script:caList.List).Cas) { $elig[[string]$c.Name] = $c } }
    $combo = C 'CmbTargetCa'
    $script:settingTargetBox = $true
    $pick = $null
    try {
        $combo.Items.Clear()
        foreach ($ca in $script:caList.List) {
            $e = $elig[[string]$ca.Name]
            $why = if (-not $issuer) { 'enter the source issuer DN (page 1) first' } elseif ($e -and -not $e.Eligible) { $e.Reason } else { $null }
            $item = [pscustomobject]@{
                Name = [string]$ca.Name
                Display = ("{0}  {1}" -f $ca.Name, $ca.SubjectDn) + $(if ($why) { "   - $why" } else { '' })
                Eligible = ($null -eq $why); Reason = $why; Ca = $ca
            }
            [void]$combo.Items.Add($item)
            if ($item.Eligible -and -not $pick) { $pick = $item }
        }
        $combo.SelectedItem = $pick
    } finally { $script:settingTargetBox = $false }
    $script:eligibleTarget = $pick
    (C 'TxtCaName').Text = [string]$pick.Name
}
function Update-ConfigInfo {
    # After the source issuer DN changed: what the info box says about it is recomputed for the DN there is
    # now - without the network, from the CAs of the last check. Its "Recovery cert" line depends on that DN
    # too, but only a new check can tell: the line says so.
    if (-not (Test-TargetChecked)) { return }
    $issuer = Get-SourceIssuerDn
    $v = Get-TargetVerdict
    $matchText = if (-not $issuer) { 'not checked - enter the source issuer DN (page 1) first' }
                 elseif ($v) { "{0} - {1}" -f $v.Verdict, $v.Reason }
                 else { 'not checked' }
    $changed = ($issuer -ne $script:checkedIssuerDn)
    if ($changed -and $script:recoveryCertificate) { $script:recoveryCertificate = $null }
    $picked = (C 'CmbTargetCa').SelectedItem
    $lines = @((C 'TxtConfigInfo').Text -split "`r`n")
    if ($changed) { $lines = @($lines | Where-Object { -not $_.StartsWith('CA status') }) }     # it was about the CA of the DN then
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith('Source issuer :')) { $lines[$i] = "Source issuer : $issuer" }
        elseif ($lines[$i].StartsWith('Target CA     :')) { $lines[$i] = "Target CA     : $(if ($picked) { $picked.Name } else { '(none)' })" }
        elseif ($lines[$i].StartsWith('Target match  :')) { $lines[$i] = "Target match  : $matchText" }
        elseif ($lines[$i].StartsWith('Recovery cert :')) { $lines[$i] = 'Recovery cert : ' + $(if ($changed) { 'not checked - the source issuer DN changed since the check; check again' } else { $script:recoveryLine }) }
    }
    (C 'TxtConfigInfo').Text = ($lines -join "`r`n")
    if ($changed) {
        # what the status bar said about the check is true for the DN it saw
        $s = [string](C 'StatusText').Text
        if ($s.StartsWith('Config check')) { (C 'StatusText').Text = 'The source issuer DN changed - check again.' }
    }
}
function Load-Kra {
    $kra = @(Get-AdcsKeyRecoveryAgentCertificate -StoreLocation CurrentUser)
    (C 'GridKra').Items.Clear()
    foreach ($k in $kra) { [void](C 'GridKra').Items.Add([pscustomobject]@{ Subject = $k.Subject; Thumbprint = $k.Thumbprint; NotAfter = $k.NotAfter }) }
    $script:kraOk = $kra.Count -gt 0
    Update-NextEnabled
    (C 'StatusText').Text = if ($script:kraOk) { "KRA certificates: $($kra.Count)" } else { 'WARNING: no KRA certificate found in CurrentUser\My - cannot continue.' }
}

# --- Step 2: EJBCA URL + client cert ---------------------------------------------
function Load-ClientCerts {
    $filter = (C 'TxtCertFilter').Text
    # The user's pick survives a change of the filter (the list is rebuilt on every keystroke).
    $current = (C 'GridClientCert').SelectedItem
    $keepThumb = if ($current) { [string]$current.Thumbprint } else { $null }
    $all = @(Get-ClientCertificate)
    if ($filter) { $all = @($all | Where-Object { $_.Subject -like "*$filter*" -or $_.Issuer -like "*$filter*" -or $_.Thumbprint -like "*$filter*" }) }
    $all = @($all | Sort-Object NotAfter -Descending)
    (C 'GridClientCert').Items.Clear()
    foreach ($c in $all) { [void](C 'GridClientCert').Items.Add($c) }
    if ($keepThumb) {
        foreach ($i in (C 'GridClientCert').Items) { if ($i.Thumbprint -eq $keepThumb) { (C 'GridClientCert').SelectedItem = $i; break } }
    }
    $want = if ($script:presetValues.ContainsKey('ClientThumbprint')) { $script:presetValues['ClientThumbprint'] } else { '' }
    if ($want -and -not (C 'GridClientCert').SelectedItem) {
        foreach ($i in (C 'GridClientCert').Items) { if ($i.Thumbprint -eq $want) { (C 'GridClientCert').SelectedItem = $i; break } }
    }
    (C 'StatusText').Text = "Client certificates: $($all.Count)"
}

# --- Step 3: config check -----------------------------------------------------------
function Test-RestOff {
    # What the last config check said about EJBCA's REST API for the inputs of this moment (no network).
    [bool]($script:restOff -and $script:restOff.Key -eq (Get-TargetKey))
}
function Test-KeyRecoveryRefused {
    # $true when the last config check for exactly the current inputs found key recovery disabled in
    # EJBCA System Configuration or this certificate unauthorized for /ra_functionality/keyrecovery.
    [bool]($script:keyRecovery -and $script:keyRecovery.Key -eq (Get-TargetKey) -and -not $script:keyRecovery.Result.Ok)
}
function Show-RestOffAlert {
    # The operator pressed "Check EJBCA": REST is off, so this is where they are told, in a message box.
    if (-not $script:restOff) { return }
    if ($script:restAlertOverride) { & $script:restAlertOverride ([string]$script:restOff.Message); return }     # the tests count it instead of showing it
    if ($NoShow) { return }
    try {
        [void][System.Windows.MessageBox]::Show($window, $script:restOff.Message + "`n`nNothing can be migrated until the API is on. Ask your EJBCA administrator to switch it on, then press 'Check EJBCA / detect target CA' again.",
            'EJBCA''s REST API is switched off', [System.Windows.MessageBoxButton]::OK, [System.Windows.MessageBoxImage]::Warning)
    } catch { }
}
function Check-Config {
    $uri = (C 'TxtBaseUri').Text
    $sel = (C 'GridClientCert').SelectedItem
    if (-not $sel) { throw 'Pick a client certificate first (step 2).' }
    $allow = (C 'ChkUntrusted').IsChecked
    $cert = Resolve-ClientCertificate -Thumbprint $sel.Thumbprint -RequirePrivateKey
    try {
        $ver = Test-EjbcaConnection -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow
    } catch {
        $hint = if (-not $allow -and $_.Exception.Message -match '(?i)certificate|trust|SSL|TLS|secure channel') {
            " (EJBCA presents a certificate this machine does not trust - tick 'Allow untrusted TLS' for a lab CA)"
        } else { '' }
        throw "$($_.Exception.Message)$hint"
    }
    $cas = @(Get-EjbcaCa -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow)
    # Keys are imported over EJBCA's REST certificate API, and a run does not fall back to the EJBCA command
    # line by itself (that way leaves keystores and passwords on the EJBCA host). So the API has to be on: when it
    # is not, the operator is told here what to ask for, and Run is refused.
    $script:restOff = $null
    $rest = Test-EjbcaRestAvailability -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow -Detailed
    if (-not $rest.Available) {
        $script:restOff = @{ Key = (Get-TargetKey); Message = (Get-EjbcaRestOffMessage -BaseUri $uri -StatusCode $rest.StatusCode -ErrorDetail $rest.Error) }
    }
    # Key recovery must be enabled in EJBCA System Configuration (and this certificate authorized to use it).
    $kr = Test-EjbcaKeyRecovery -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow
    $script:keyRecovery = @{ Key = (Get-TargetKey); Result = $kr }
    $krText = if ($kr.Enabled -eq $false) { "SWITCHED OFF - $($kr.Detail)" }
              elseif ($kr.Enabled -eq $true -and $kr.Authorized -eq $false) { "NOT AUTHORIZED - $($kr.Detail)" }
              elseif ($kr.Enabled -eq $true) { $kr.Detail }
              else { "not known - $($kr.Detail)" }
    # The source issuer DN is the address of the import and of the recovery. With the command line of step 3
    # at hand, whether the CA that has it is active (and of which type) is read there: the web service does
    # not say. Nothing is read when no CA has the DN; a command line that does not answer changes nothing.
    $issuer = Get-SourceIssuerDn
    $script:caStatusNote = $null
    $cliTransport = Get-CliTransport
    if ($cliTransport -and $issuer) {
        try {
            $withStatus = Resolve-EjbcaTargetCa -IssuerDn $issuer -Ca $cas -Transport $cliTransport -TimeoutSeconds 60
            $cas = @($withStatus.AllCas)
            if ($withStatus.TargetCaName -and $withStatus.StatusError) { $script:caStatusNote = "could not be read over the command line ($($withStatus.StatusError)); whether that CA is active is not known here" }
        } catch { $script:caStatusNote = "could not be read over the command line ($($_.Exception.Message)); whether that CA is active is not known here" }
    }
    # kept for the summary and for Run: the verdict for these inputs can then be re-evaluated without the network
    $script:caList = @{ Key = (Get-TargetKey); List = $cas }
    $script:checkedIssuerDn = $issuer
    # Every recovery makes EJBCA issue a certificate of its own, which the run revokes at once: that needs
    # the right to revoke, and without it every key would fail right after its import. (A run with the
    # revocation unticked needs no such right: the info box says so, and no run is refused.)
    $mayRevoke = Test-EjbcaAuthorization -Resource '/ra_functionality/revoke_end_entity' -BaseUri $uri -ClientCertificate $cert `
        -AllowUntrustedCertificate:$allow
    $script:revokeRight = @{ Key = (Get-TargetKey); Allowed = $mayRevoke }
    $revokeText = Get-RevokeRightText $mayRevoke
    # Every CA of EJBCA is listed; only one that can take the certificates of the source issuer DN can be picked.
    Update-TargetCaBox
    # Does an EJBCA CA have the source issuer DN? That is what the import is addressed by.
    $verdictText = 'not checked - enter the source issuer DN (page 1) first'
    $r = $null
    if ($issuer) {
        $r = Resolve-EjbcaTargetCa -IssuerDn $issuer -Ca $cas
        $verdictText = "{0} - {1}" -f $r.Verdict, $r.Reason
    }
    if ($script:presetCombo.ContainsKey('CmbTargetCa')) {
        # The preset names a target CA: it is selected only when that CA can take the certificates of the
        # source issuer DN - the rule of the box, which has just selected the one CA that can. Any other is
        # not selected. (The box used to take any CA, and to write the source issuer DN with it: a preset
        # that named the lab's first CA replaced, on the first check of a wizard start, the DN of another
        # source CA - without a word.)
        $want = $script:presetCombo['CmbTargetCa']
        [void]$script:presetCombo.Remove('CmbTargetCa')
        $hit = @((C 'CmbTargetCa').Items | Where-Object { $_.Name -eq $want })
        if ($hit.Count -gt 0 -and $hit[0].Eligible) { (C 'CmbTargetCa').SelectedItem = $hit[0] }
    }
    $picked = (C 'CmbTargetCa').SelectedItem
    # What a recovery will do with the certificate, from the end entity profile (and, when it reuses the
    # original, whether EJBCA's CA is the CA that signed the source certificates). It takes the source
    # issuer DN, so there is nothing to tell without one.
    $recoveryText = 'not checked - enter the source issuer DN (page 1) first'
    $script:recoveryCertificate = $null
    if ($issuer) {
        try {
            $sourceCaCert = $null
            $cfg = [string](C 'CmbSourceCa').Text
            if ($cfg -and $script:caByConfig.ContainsKey($cfg)) { try { $sourceCaCert = (Get-AdcsCaCertificate -CaConfig $cfg).Certificate } catch { } }
            $rc = Test-EjbcaRecoveryCertificate -EeProfile (Get-RunEeProfile) -IssuerDn $issuer -SourceCaCertificate $sourceCaCert `
                -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow
            $script:recoveryCertificate = @{ Key = (Get-TargetKey); IssuerDn = $issuer; Profile = (Get-RunEeProfile).ToLowerInvariant(); Result = $rc }
            $recoveryText = $rc.Summary
        } catch { $recoveryText = "not checked - $($_.Exception.Message)" }
    }
    $script:recoveryLine = $recoveryText
    $info = @(
            "EJBCA version : $ver",
            "CAs detected  : $($cas.Count)",
            ("  " + (($cas | ForEach-Object { $_.Name }) -join ', ')),
            "Source issuer : $issuer",
            "Target CA     : $(if ($picked) { $picked.Name } else { '(none)' })",
            "Target match  : $verdictText")
    if ($script:caStatusNote) { $info += "CA status      : $($script:caStatusNote)" }
    if ($script:restOff) { $info += "REST import   : SWITCHED OFF - a run needs EJBCA's REST certificate API. Ask an EJBCA administrator to switch it on (the message box says how), then press this button again." }
    else { $info += "REST import   : EJBCA's REST certificate API is enabled (keys are imported over it)" }
    $info += "Key recovery  : $krText"
    $info += @("Revoke right  : $revokeText", "Recovery cert : $recoveryText")
    (C 'TxtConfigInfo').Text = ($info -join "`r`n")
    if ($script:restOff) { Show-RestOffAlert }
    if (-not $issuer) {
        (C 'StatusText').Text = 'Config check: the source issuer DN is not known - enter it on page 1; nothing can be migrated without it'
    } elseif ($script:restOff) {
        (C 'StatusText').Text = 'Config check: EJBCA''s REST certificate API is switched off - ask an EJBCA administrator to switch it on; a run is refused until then'
    } elseif (-not $kr.Ok) {
        (C 'StatusText').Text = if ($kr.Enabled -eq $false) { 'Config check: key recovery is SWITCHED OFF in EJBCA System Configuration - enable it in Admin Web, then check again' }
                                else { 'Config check: this certificate is NOT authorized for key recovery on EJBCA (/ra_functionality/keyrecovery)' }
    } elseif ($r -and $r.Verdict -ne 'Found') {
        (C 'StatusText').Text = "Config check: no usable EJBCA CA matches the source issuer DN ($($r.Verdict))"
    } elseif ($mayRevoke -eq $false -and (Test-RevokeOn)) {
        (C 'StatusText').Text = 'Config check: this certificate may NOT revoke on EJBCA - a run would fail at every key (step 3, Revoke right)'
    } elseif ($script:recoveryCertificate -and -not $script:recoveryCertificate.Result.Ok) {
        (C 'StatusText').Text = "Config check: the end entity profile '$((Get-RunEeProfile))' would fail every recovery (step 3, Recovery certificate)"
    } else {
        (C 'StatusText').Text = "Config check OK ($($cas.Count) CAs)"
    }
    Update-PlaceholderCaPanel
}
function Get-RunEeProfile {
    # The end entity profile the keys are imported with (step 3)
    $n = ((C 'TxtEeProfile').Text -replace '\s', '')
    if ($n) { $n } else { 'EMPTY' }
}
function Get-TargetVerdict {
    # The verdict for the CURRENT issuer DN against the CAs of the last config check - no network.
    # $null when no check was made for exactly this EJBCA URL / client certificate.
    $issuer = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
    if (-not $issuer -or -not $script:caList -or $script:caList.Key -ne (Get-TargetKey)) { return $null }
    Resolve-EjbcaTargetCa -IssuerDn $issuer -Ca $script:caList.List
}
function Test-RevokeOn {
    # Whether the run revokes the certificates EJBCA issues for its recoveries (the tick box of step 5)
    [bool](C 'ChkRevoke').IsChecked
}
function Get-RevokeRightText($Allowed) {
    # The info box's line about the right to revoke, for the revocation as it is ticked right now
    if (Test-RevokeOn) {
        if ($Allowed -eq $false) { 'NOT allowed for this certificate (/ra_functionality/revoke_end_entity) - every key would fail at its revocation' }
        elseif ($Allowed) { 'allowed - the certificate EJBCA issues for each recovery is revoked again' }
        else { 'not known (EJBCA did not answer) - a recovery whose revocation EJBCA refuses fails' }
    } else {
        if ($Allowed -eq $false) { 'NOT allowed for this certificate (/ra_functionality/revoke_end_entity) - not needed: the revocation is unticked (step 5), the certificates EJBCA issues are left valid' }
        elseif ($Allowed) { 'allowed - not used: the revocation is unticked (step 5), the certificates EJBCA issues are left valid' }
        else { 'not known (EJBCA did not answer) - not needed: the revocation is unticked (step 5), the certificates EJBCA issues are left valid' }
    }
}
function Update-RevokeRightLine {
    # The tick box changed after the check: the line about the right to revoke follows it - no network,
    # from what the last check for exactly this EJBCA and certificate was told.
    if (-not $script:revokeRight -or $script:revokeRight.Key -ne (Get-TargetKey)) { return }
    $lines = @((C 'TxtConfigInfo').Text -split "`r`n")
    $found = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith('Revoke right  :')) { $lines[$i] = 'Revoke right  : ' + (Get-RevokeRightText $script:revokeRight.Allowed); $found = $true }
    }
    if ($found) { (C 'TxtConfigInfo').Text = ($lines -join "`r`n") }
}
function Test-RevokeRefused {
    # $true when the last config check for exactly the current inputs found that the certificate may not
    # revoke: every key would fail at its revocation, so nothing is started. Not so with the revocation
    # unticked: such a run never revokes.
    [bool]((Test-RevokeOn) -and $script:revokeRight -and $script:revokeRight.Key -eq (Get-TargetKey) -and $script:revokeRight.Allowed -eq $false)
}
function Confirm-KeepIssuedCertificates {
    # Asked when the operator unticks the revocation (step 5): that leaves a valid certificate of
    # EJBCA's own on every key of the run.
    if ($script:keepIssuedConfirmOverride) { return [bool](& $script:keepIssuedConfirmOverride) }
    if ($NoShow) { return $false }          # no window: nobody could answer, so the revocation stays on
    $text = @(
        'Leave the certificates EJBCA issues valid?',
        '',
        'Every key makes EJBCA issue one certificate of its own around the recovered key (one more on every re-run).',
        'With the revocation unticked they stay valid until someone revokes them in EJBCA:',
        '  - same subject and public key as the original certificate;',
        '  - valid for the lifetime of the EJBCA certificate profile, whatever the original''s expiry;',
        '  - with a placeholder CA, trusted only where that CA''s certificate was installed as trusted;',
        '  - with the real CA''s key in EJBCA, a fully valid certificate of that CA;',
        '  - unknown to AD CS: revoking the original there does not revoke them.',
        '',
        'Such a run needs no right to revoke. The run grid, the journal and the run log name every certificate',
        'left valid, with the command that revokes it later (Revoke-EjbcaIssuedCertificate).',
        '',
        'Leave them valid?'
    ) -join "`r`n"
    $answer = [System.Windows.MessageBox]::Show($window, $text, 'Leave the certificates EJBCA issues valid', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    return ($answer -eq [System.Windows.MessageBoxResult]::Yes)
}
function Test-RecoveryCertificateCurrent {
    # Whether what the last check found out about the recovery is about exactly the inputs of now:
    # this EJBCA, this certificate, this source issuer DN and this end entity profile.
    [bool]($script:recoveryCertificate -and $script:recoveryCertificate.Key -eq (Get-TargetKey) -and
           $script:recoveryCertificate.IssuerDn -eq (Get-SourceIssuerDn) -and
           $script:recoveryCertificate.Profile -eq (Get-RunEeProfile).ToLowerInvariant())
}
function Test-RecoveryCertificateRefused {
    # $true when the last config check for exactly the current inputs and end entity profile found that
    # every recovery would fail (the profile reuses the original certificate while EJBCA's CA is not the
    # CA that signed the source certificates, or it allows no clear-text password): nothing is started.
    [bool]((Test-RecoveryCertificateCurrent) -and -not $script:recoveryCertificate.Result.Ok)
}

# --- Step 3: the placeholder CA ------------------------------------------------------
# The import and the recovery are addressed by the issuer DN, so EJBCA must have an ACTIVE CA with
# that DN before anything can be migrated. On EJBCA Community Edition neither the web service (it
# answers "This method can only be used in Enterprise edition.") nor REST can create it, so the wizard
# creates it over the EJBCA command line - and without that access hands the operator the command, or
# what an administrator enters in EJBCA's Admin Web instead (Get-EjbcaPlaceholderCaProperties). A real
# CA is created: never twice, never unconfirmed, and always logged.
function ConvertTo-PlaceholderCaName([string]$Text) {
    # EJBCA CA names made of letters, digits, '.', '_' and '-'
    $n = ($Text -replace '[^A-Za-z0-9._-]', '-')
    $n = ($n -replace '-{2,}', '-').Trim('-', '.')
    if ($n -and $n -notmatch '^[A-Za-z0-9]') { $n = 'CA-' + $n }
    if ($n.Length -gt 100) { $n = $n.Substring(0, 100) }
    $n
}
function Get-PlaceholderCaSpec {
    # What would be created right now: the source issuer DN as the subject, and the panel's choices.
    $years = 0
    [void][int]::TryParse((C 'TxtPlaceholderYears').Text.Trim(), [ref]$years)
    [pscustomobject]@{
        CaName    = (C 'TxtPlaceholderCaName').Text.Trim()
        SubjectDn = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
        KeySize   = [int](C 'CmbPlaceholderKeySize').SelectedItem
        Years     = $years
    }
}
function Test-PlaceholderCaSpec($Spec) {
    # $null when the panel's choices can be used; otherwise what is wrong with them
    if (-not $Spec.SubjectDn) { return 'Enter the source issuer DN first (step 1).' }
    if ($Spec.CaName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') {
        return "CA name '$($Spec.CaName)': use letters, digits, '.', '_' and '-', starting with a letter or a digit."
    }
    if ($Spec.Years -lt 1 -or $Spec.Years -gt 100) { return 'The validity must be a number of years between 1 and 100.' }
    $null
}
function Get-PlaceholderCaCommandText($Spec) {
    Get-EjbcaPlaceholderCaCommand -CaName $Spec.CaName -SubjectDn $Spec.SubjectDn -KeySize $Spec.KeySize -ValidityDays ($Spec.Years * 365)
}
function Get-CliTransport {
    # What the panel's fields say about reaching the EJBCA CLI (a hashtable for Invoke-EjbcaCli);
    # $null when nothing is configured. Without a host the CLI runs on this computer.
    $t = @{}
    if ((C 'TxtCliHost').Text.Trim()) {
        $t['SshHost'] = (C 'TxtCliHost').Text.Trim()
        if ((C 'TxtCliUser').Text.Trim()) { $t['SshUser'] = (C 'TxtCliUser').Text.Trim() }
        if ((C 'TxtCliKeyFile').Text.Trim()) { $t['SshKeyFile'] = (C 'TxtCliKeyFile').Text.Trim() }
    }
    if ((C 'ChkCliSudo').IsChecked) { $t['Sudo'] = $true }
    if ((C 'TxtCliContainer').Text.Trim()) { $t['DockerContainer'] = (C 'TxtCliContainer').Text.Trim() }
    if ((C 'TxtCliPath').Text.Trim()) { $t['EjbcaCliPath'] = (C 'TxtCliPath').Text.Trim() }
    elseif ($t.ContainsKey('SshHost') -and -not $t.ContainsKey('DockerContainer')) { $t['AutoDetectDeployment'] = $true }
    if (-not $t.ContainsKey('SshHost') -and -not $t.ContainsKey('EjbcaCliPath')) { return $null }
    $t
}
function Format-CliTransport($Transport) {
    (($Transport.Keys | Sort-Object | ForEach-Object { "$_=$($Transport[$_])" }) -join ' ')
}
function Update-PlaceholderCaPanel {
    # Shown when the check made for exactly these inputs found no EJBCA CA with the source issuer DN - or
    # that the source issuer DN is not known at all (the headline says which; nothing can be created then).
    # When a CA is to be created, it proposes a name - the source CA's when the DN is that CA's, otherwise
    # the CN of the DN - unless the operator typed one.
    $v = Get-TargetVerdict
    $noDn = (Test-TargetChecked) -and -not (Get-SourceIssuerDn)
    $script:issuerDnUnknown = $noDn
    $show = $noDn -or ($null -ne $v -and $v.Verdict -eq 'Missing')
    (C 'PanelPlaceholderCa').Visibility = if ($show) { 'Visible' } else { 'Collapsed' }
    if ($noDn) {
        (C 'TxtPlaceholderHeadline').Text = 'THE SOURCE ISSUER DN IS NOT KNOWN YET. NOTHING CAN BE MIGRATED UNTIL IT IS: the import and the recovery are addressed by it.'
        (C 'TxtPlaceholderHint').Text = 'It is filled in on page 1 from the source CA''s certificate (discovered, or typed as a configuration); when that certificate cannot be read, enter it there by hand. Then press ''Check EJBCA / detect target CA'' again.'
    } else {
        (C 'TxtPlaceholderHeadline').Text = $script:placeholderHeadlineDefault
        (C 'TxtPlaceholderHint').Text = $script:placeholderHintDefault
    }
    if ($show -and -not $noDn) {
        $typed = (C 'TxtPlaceholderCaName').Text.Trim()
        if (-not $typed -or $typed -eq $script:placeholderCaNameDefault) {
            $caName = $null
            $cfg = [string](C 'CmbSourceCa').Text
            if ($script:issuerDnSource -eq $cfg -and $script:caByConfig.ContainsKey($cfg)) { $caName = [string]$script:caByConfig[$cfg].CaName }
            if (-not $caName) {
                $m = [regex]::Match($v.IssuerDn, '(?:^|,)\s*CN=([^,]+)')
                if ($m.Success) { $caName = $m.Groups[1].Value.Trim() }
            }
            $script:placeholderCaNameDefault = ConvertTo-PlaceholderCaName $caName
            (C 'TxtPlaceholderCaName').Text = $script:placeholderCaNameDefault
        }
        if (-not (C 'RbPlaceholderFromWizard').IsChecked -and -not (C 'RbPlaceholderInEjbca').IsChecked) {
            # Not chosen yet (nor by a preset): from here when the command line can be reached, otherwise in EJBCA.
            if (Get-CliTransport) { (C 'RbPlaceholderFromWizard').IsChecked = $true } else { (C 'RbPlaceholderInEjbca').IsChecked = $true }
        }
    }
    Update-PlaceholderMode
    Set-PlaceholderCreateVisible (-not $noDn)
}
function Set-PlaceholderCreateVisible([bool]$Visible) {
    # The part of the placeholder panel that creates a CA (the fields, who creates it, the buttons, the
    # property list): nothing there is to create while the source issuer DN is not known.
    $v = if ($Visible) { 'Visible' } else { 'Collapsed' }
    foreach ($n in 'PanelPlaceholderFields', 'TxtPlaceholderWho', 'RbPlaceholderFromWizard', 'RbPlaceholderInEjbca', 'PanelPlaceholderButtons') { (C $n).Visibility = $v }
    if (-not $Visible) { (C 'PanelPlaceholderProperties').Visibility = 'Collapsed' }
}
function Test-PlaceholderFromWizard { [bool](C 'RbPlaceholderFromWizard').IsChecked }
function Get-PlaceholderCaPropertiesText($Spec) {
    # What has to be entered in EJBCA's Admin Web for exactly the CA the wizard's command would make.
    Get-EjbcaPlaceholderCaProperties -CaName $Spec.CaName -SubjectDn $Spec.SubjectDn -KeySize $Spec.KeySize -ValidityDays ($Spec.Years * 365) -AsText
}
function Update-PlaceholderProperties {
    # The list follows the panel's choices (name, key, validity) and the source issuer DN. On the page it
    # stands in two boxes, by Admin Web page: the token with its key pair on the left, the CA on the right.
    $spec = Get-PlaceholderCaSpec
    $problem = Test-PlaceholderCaSpec $spec
    try {
        if ($problem) {
            (C 'TxtPlaceholderPropertiesToken').Text = $problem
            (C 'TxtPlaceholderProperties').Text = ''
            return
        }
        $token = New-Object System.Collections.Generic.List[string]
        $ca = New-Object System.Collections.Generic.List[string]
        $into = $token
        foreach ($line in @(Get-PlaceholderCaPropertiesText $spec)) {
            if ($line -like 'WHERE  Certificate Authorities*') { $into = $ca }
            if ($line -and $line -notlike 'Placeholder CA *') { $into.Add($line) }       # no title line, no blank lines on the page
        }
        (C 'TxtPlaceholderPropertiesToken').Text = ($token -join "`r`n")
        (C 'TxtPlaceholderProperties').Text = ($ca -join "`r`n")
    } catch {
        (C 'TxtPlaceholderPropertiesToken').Text = "The properties cannot be listed: $($_.Exception.Message)"
        (C 'TxtPlaceholderProperties').Text = ''
    }
}
function Update-PlaceholderMode {
    # "From this wizard": the Create button (and the command-line access matters) - the page scrolls to the
    # button. "In EJBCA itself": the list of properties, which then takes the page, and the page scrolls to it.
    # The ejbca.sh command can be copied either way - it is the other manual way.
    # (While the source issuer DN is not known, the panel only says that: neither way is on offer.)
    $fromWizard = (Test-PlaceholderFromWizard) -and -not $script:issuerDnUnknown
    (C 'BtnCreatePlaceholderCa').Visibility = if ($fromWizard) { 'Visible' } else { 'Collapsed' }
    (C 'BtnCopyPlaceholderProperties').Visibility = if ($fromWizard) { 'Collapsed' } else { 'Visible' }
    (C 'PanelPlaceholderProperties').Visibility = if ($fromWizard) { 'Collapsed' } else { 'Visible' }
    if (-not $fromWizard -and -not $script:issuerDnUnknown) { Update-PlaceholderProperties }
    Update-Step3Layout
    try {
        (C 'Step3Top').UpdateLayout()
        $shown = ((C 'PanelPlaceholderCa').Visibility -eq 'Visible')
        if ($shown -and $fromWizard) { (C 'BtnCreatePlaceholderCa').BringIntoView() }
        elseif ($shown -and -not $script:issuerDnUnknown) { (C 'Step3Top').ScrollToBottom() }
    } catch { }
    Update-CliAccessExpander
}
function Update-CliAccessExpander {
    # Open while the access matters: to create the placeholder CA from here, or because some is configured. The
    # import never needs it (keys go in over REST), and to create the CA in EJBCA itself it is not needed.
    $filled = ((C 'TxtCliHost').Text.Trim() -or (C 'TxtCliUser').Text.Trim() -or (C 'TxtCliKeyFile').Text.Trim() -or
               (C 'TxtCliContainer').Text.Trim() -or (C 'TxtCliPath').Text.Trim() -or (C 'ChkCliSudo').IsChecked)
    $forCa = ((C 'PanelPlaceholderCa').Visibility -eq 'Visible') -and (Test-PlaceholderFromWizard) -and -not $script:issuerDnUnknown
    (C 'ExpCliAccess').IsExpanded = [bool]($forCa -or $filled)
}
function Update-Step3Layout {
    # The upper part of step 3 (target CA, placeholder panel, command-line access, property list) may be
    # taller than the page: it then scrolls, and the info box keeps the lower 162 px of the page. While the
    # property list is shown, that list takes the page instead: what the last check said is not needed then.
    $page = [double](C 'Step3').Parent.ActualHeight
    $list = ((C 'PanelPlaceholderCa').Visibility -eq 'Visible') -and -not $script:issuerDnUnknown -and -not (Test-PlaceholderFromWizard)
    (C 'TxtConfigInfo').Visibility = if ($list) { 'Collapsed' } else { 'Visible' }
    (C 'Step3Top').MaxHeight = [Math]::Max(150, $page - $(if ($list) { 2 } else { 162 }))
}
function Set-ClipboardText([string]$Text) {
    # The tests and the headless modes read $script:clipboardText; the clipboard itself is only
    # touched when the window is really shown.
    $script:clipboardText = $Text
    if (-not $NoShow) { try { [System.Windows.Clipboard]::SetText($Text) } catch { } }
}
function Copy-PlaceholderCaCommand {
    $spec = Get-PlaceholderCaSpec
    $problem = Test-PlaceholderCaSpec $spec
    if ($problem) { throw $problem }
    $command = Get-PlaceholderCaCommandText $spec
    Set-ClipboardText $command
    (C 'TxtConfigInfo').Text = (@(
        'An EJBCA administrator runs this on the EJBCA host (or in its container); then press ''Check EJBCA / detect target CA'' again.',
        '', $command) -join "`r`n")
    (C 'StatusText').Text = 'The command that creates the placeholder CA is on the clipboard - have an EJBCA administrator run it, then check again.'
}
function Copy-PlaceholderProperties {
    # For the administrator who creates the CA in EJBCA's Admin Web: the same list the page shows.
    $spec = Get-PlaceholderCaSpec
    $problem = Test-PlaceholderCaSpec $spec
    if ($problem) { throw $problem }
    $text = (Get-PlaceholderCaPropertiesText $spec) -join "`r`n"
    Set-ClipboardText $text
    (C 'StatusText').Text = 'The properties of the placeholder CA are on the clipboard - enter them in EJBCA (Administration: Crypto Tokens, then Certificate Authorities), then press ''Check EJBCA / detect target CA'' again.'
}
function Confirm-PlaceholderCa($Spec, [string]$Command, $Transport) {
    if ($script:confirmOverride) { return [bool](& $script:confirmOverride $Spec $Command $Transport) }
    $how = if ($Transport.SshHost) { 'over SSH to ' + $(if ($Transport.SshUser) { "$($Transport.SshUser)@" }) + $Transport.SshHost } else { 'with the EJBCA CLI on this computer' }
    $text = @(
        'Create a CA on EJBCA now?',
        '',
        "CA name  : $($Spec.CaName)",
        "Subject  : $($Spec.SubjectDn)",
        "Key      : RSA $($Spec.KeySize), valid for $($Spec.Years) year(s)",
        "How      : $how, running the EJBCA command line",
        '',
        "This is a real, active CA under the source CA's name, with a key of its own. It cannot sign anything that chains to the real CA, and the delivered keystores keep the original certificates."
    ) -join "`r`n"
    $answer = [System.Windows.MessageBox]::Show($window, $text, 'Create placeholder CA', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    return ($answer -eq [System.Windows.MessageBoxResult]::Yes)
}
function Start-PlaceholderCa {
    if ($script:caCreate) { (C 'StatusText').Text = 'A placeholder CA is being created - wait for it to finish.'; return $false }
    # What the last check said comes first: only its "Missing" offers anything to create at all.
    $v = Get-TargetVerdict
    if (-not $v) { (C 'StatusText').Text = 'Press ''Check EJBCA / detect target CA'' first.'; return $false }
    if ($v.Verdict -ne 'Missing') { (C 'StatusText').Text = "Nothing to create: $($v.Verdict) - $($v.Reason)"; Update-PlaceholderCaPanel; return $false }
    Update-PlaceholderCaPanel
    $spec = Get-PlaceholderCaSpec
    $problem = Test-PlaceholderCaSpec $spec
    if ($problem) { (C 'StatusText').Text = $problem; return $false }
    $command = Get-PlaceholderCaCommandText $spec
    $transport = Get-CliTransport
    if (-not $transport) {
        # No command-line access from this computer: the command is what an EJBCA administrator needs.
        Set-ClipboardText $command
        (C 'TxtConfigInfo').Text = (@(
            'The placeholder CA cannot be created from here: no EJBCA command-line access is configured (step 3).',
            'An EJBCA administrator runs this on the EJBCA host, or in its container; then press ''Check EJBCA / detect target CA'' again.',
            '', $command) -join "`r`n")
        (C 'StatusText').Text = 'The command that creates the placeholder CA is on the clipboard and shown above - have an EJBCA administrator run it.'
        return $false
    }
    if (-not (Confirm-PlaceholderCa $spec $command $transport)) { (C 'StatusText').Text = 'Cancelled - nothing was created.'; return $false }
    $params = @{
        ModulePath     = $ModulePath
        Thumbprint     = [string](C 'GridClientCert').SelectedItem.Thumbprint
        BaseUri        = (C 'TxtBaseUri').Text
        AllowUntrusted = [bool](C 'ChkUntrusted').IsChecked
        CaName         = $spec.CaName
        SubjectDn      = $spec.SubjectDn
        KeySize        = $spec.KeySize
        ValidityDays   = $spec.Years * 365
        Transport      = $transport
    }
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript($caCreateScript).AddArgument($params)
        $script:caCreate = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Spec = $spec; Command = $command; Transport = $transport }
    } catch {
        $script:caCreate = $null
        (C 'StatusText').Text = "Creating the placeholder CA could not start: $($_.Exception.Message)"
        return $false
    }
    (C 'BtnCreatePlaceholderCa').IsEnabled = $false
    (C 'StatusText').Text = "Creating placeholder CA '$($spec.CaName)' on EJBCA (command line)..."
    $timer.Start()
    return $true
}
function Write-CaLog($Result, [string[]]$Errors, $Spec, [string]$Command, $Transport) {
    # What was asked for, what ran and what EJBCA answered. EJBCA's audit log names the account that
    # ran the CLI, not this operator, so this is where the operator's action is recorded.
    $logPath = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-gui-ca-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.log')
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('wizard placeholder CA log ' + (Get-Date -Format 's'))
    $lines.Add("CA name      : $($Spec.CaName)")
    $lines.Add("subject DN   : $($Spec.SubjectDn)")
    $lines.Add("key          : RSA $($Spec.KeySize), $($Spec.Years) year(s)")
    $lines.Add("EJBCA CLI via: $(Format-CliTransport $Transport)")
    $lines.Add("command      : $Command")
    if ($Result) {
        $lines.Add("outcome      : $($Result.Outcome) (success=$($Result.Success), verified=$($Result.Verified), exit code $($Result.ExitCode))")
        if ($Result.CommandLine) { $lines.Add("ran          : $($Result.CommandLine)") }
        if ($Result.Output) {
            $lines.Add('EJBCA CLI output:')
            foreach ($l in @($Result.Output -split "`n")) { $lines.Add('  ' + $l) }
        }
    }
    if ($Errors.Count -gt 0) { $lines.Add('errors:'); foreach ($l in $Errors) { $lines.Add('  ' + $l) } }
    $script:caLogPath = $logPath
    try { Set-Content -LiteralPath $logPath -Value $lines -Encoding UTF8 } catch { }
    $logPath
}
function Complete-PlaceholderCa {
    $q = $script:caCreate
    $script:caCreate = $null
    (C 'BtnCreatePlaceholderCa').IsEnabled = $true
    $r = $null
    $errs = @()
    try { $o = @($q.PS.EndInvoke($q.Handle)); if ($o.Count -gt 0) { $r = $o[-1] } } catch { $errs += $_.Exception.Message }
    $errs += @($q.PS.Streams.Error | ForEach-Object { $_.ToString() })
    $q.PS.Dispose()
    $logPath = Write-CaLog $r $errs $q.Spec $q.Command $q.Transport
    if ($r -and $r.Success) {
        $what = if ($r.Outcome -eq 'Created') { "Placeholder CA '$($r.ExistingCaName)' created on EJBCA" }
                else { "EJBCA already has CA '$($r.ExistingCaName)' with the source issuer DN" }
        # The verdict for the current inputs governs the summary and Run: it must be made fresh.
        $checkFailed = $null
        (C 'StatusText').Text = "$what - checking EJBCA again..."
        try { Check-Config } catch { $checkFailed = $_.Exception.Message }
        $v = Get-TargetVerdict
        (C 'StatusText').Text = if ($v -and $v.Verdict -eq 'Found') { "$what - EJBCA now has the target CA." }
                                elseif ($checkFailed) { "$what, but the config check failed: $checkFailed" }
                                else { "$what, but the target CA is still not detected ($($v.Verdict)) - press 'Check EJBCA / detect target CA' again." }
    } else {
        $detail = @($errs | ForEach-Object { $_ })
        if ($r -and $r.Output) { $detail += @(([string]$r.Output -split "`n")) }
        (C 'TxtConfigInfo').Text = (@('Creating the placeholder CA FAILED - nothing else was changed.', '') + $detail + @('', "Details: $logPath")) -join "`r`n"
        (C 'StatusText').Text = "Creating the placeholder CA failed - see the details on this page ($logPath)"
    }
    Update-PlaceholderCaPanel
}

# --- Step 4: certificates ------------------------------------------------------------
function Load-Templates {
    # Archival templates for the source CA (AD); '*' = every template (non-archival certs cannot be recovered).
    # Templates currently published on the chosen CA are ordered first, while other forest archival templates stay
    # available (a retiring CA may have unpublished its archival template while issued certificates remain in DB).
    (C 'CmbTemplate').Items.Clear()
    $script:archivalTemplates = @{}
    $templates = @()
    try { $templates = @(Get-AdcsArchivalTemplate | Where-Object Archive) } catch { }
    foreach ($t in $templates) {
        if ($t.Name) { $script:archivalTemplates[[string]$t.Name] = $t }
    }
    $published = @()
    $cfg = [string](C 'CmbSourceCa').Text
    if ($cfg -and $script:caByConfig.ContainsKey($cfg)) {
        $caObj = $script:caByConfig[$cfg]
        if ($caObj.PSObject.Properties['PublishedTemplates'] -and $caObj.PublishedTemplates) {
            $published = @($caObj.PublishedTemplates)
        }
    }
    $names = @()
    if ($published.Count -gt 0 -and $templates.Count -gt 1) {
        $pubSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($p in $published) { [void]$pubSet.Add([string]$p) }
        $onCa = @($templates | Where-Object { $pubSet.Contains([string]$_.Name) } | ForEach-Object { [string]$_.Name })
        $other = @($templates | Where-Object { -not $pubSet.Contains([string]$_.Name) } | ForEach-Object { [string]$_.Name })
        $names = @($onCa) + @($other)
    } else {
        $names = @($templates | ForEach-Object { [string]$_.Name })
    }
    foreach ($n in $names) { [void](C 'CmbTemplate').Items.Add($n) }
    [void](C 'CmbTemplate').Items.Add('*')
    Select-PresetCombo 'CmbTemplate' $null
    if (-not (C 'CmbTemplate').SelectedItem) { (C 'CmbTemplate').SelectedIndex = 0 }
    if ($names.Count -eq 0) {
        (C 'TxtCertInfo').Text = 'WARNING: no archival template found in Active Directory; only "*" (all templates) is available - certificates from non-archival templates cannot be recovered.'
    } else {
        (C 'TxtCertInfo').Text = "Archival template(s): $($names -join ', ')"
    }
}

# The list is read from AD CS by the module: for 35,000 certificates that is five seconds and more. With the
# window shown, it is read on a runspace of its own under the progress window - the wizard's window is not dead
# meanwhile, and Cancel ends it. Without a window (the tests, the headless modes) it is read right here.
$loadCertsScript = @'
param($ModulePath, $CaConfig, $Restrict, $Out)
$ErrorActionPreference = 'Stop'
if (-not (Get-Module PkiMigration)) { Import-Module $ModulePath -Force }
Get-AdcsIssuedCertificate -CaConfig $CaConfig -Restrict $Restrict -Out $Out
'@
function Get-CertRows([string]$CaConfig, [string]$Restrict, [string]$Out, [string]$What) {
    # The rows of the list - or $null, when the operator cancelled the loading.
    $main = [System.Windows.Window]::GetWindow((C 'GridCerts'))
    $dialog = $null
    if (-not ($main -and $main.IsVisible)) {
        if (-not $script:loadInBackground) { return , @(Get-AdcsIssuedCertificate -CaConfig $CaConfig -Restrict $Restrict -Out $Out) }
    } else {
        $dialog = New-ProgressDialog $What 1 -Indeterminate
    }
    if (-not $script:loadRunspace) {
        # one runspace for every loading of this session: the module is imported in it once
        $script:loadRunspace = [runspacefactory]::CreateRunspace()
        $script:loadRunspace.ApartmentState = 'STA'
        $script:loadRunspace.Open()
    }
    $ps = [powershell]::Create()
    $ps.Runspace = $script:loadRunspace
    $null = $ps.AddScript($loadCertsScript).AddArgument($ModulePath).AddArgument($CaConfig).AddArgument($Restrict).AddArgument($Out)
    $script:progressCancel = $false
    $script:progressDone = $false
    $rows = $null
    $errors = @()
    $waited = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($dialog) {
            $dialog.Window.Add_Closed({ if (-not $script:progressDone) { $script:progressCancel = $true } })
            $main.IsEnabled = $false                 # modal: nothing else can be started or changed meanwhile
            $dialog.Window.Show()
        }
        $handle = $ps.BeginInvoke()
        while (-not $handle.IsCompleted) {
            # the window repaints and takes what was clicked meanwhile
            $null = (C 'GridCerts').Dispatcher.Invoke([Action] { }, [System.Windows.Threading.DispatcherPriority]::ApplicationIdle)
            if ($script:progressCancel -or ($script:progressCancelAfterMs -ge 0 -and $waited.ElapsedMilliseconds -ge $script:progressCancelAfterMs)) {
                $script:progressCancel = $true
                try { $ps.Stop() } catch { }
                break
            }
            if (-not $handle.IsCompleted) { Start-Sleep -Milliseconds 15 }
        }
        if ($handle.IsCompleted -and -not $script:progressCancel) {
            try { $rows = @($ps.EndInvoke($handle)) } catch { $errors += $_.Exception.Message }
            $errors += @($ps.Streams.Error | ForEach-Object { $_.ToString() } | Where-Object { $_ })
        }
    } finally {
        $script:progressDone = $true
        if ($dialog) {
            try { $dialog.Window.Close() } catch { }
            $main.IsEnabled = $true
        }
        $ps.Dispose()
    }
    if ($errors.Count -gt 0) { throw ('The certificate list could not be read: ' + ($errors -join ' ; ')) }
    if ($null -eq $rows) { return $null }              # cancelled
    return , $rows
}
function Load-Certs {
    $cfg = (C 'CmbSourceCa').Text
    if (-not $cfg) { throw 'No CA configuration selected (step 1).' }
    if ((C 'CmbTemplate').Items.Count -eq 0) { Load-Templates }
    $tpl = (C 'CmbTemplate').SelectedItem
    if (-not $tpl) { throw 'No template available - press Load.' }
    # The list is about to be loaded for this CA: the issuer DN is settled for it first (Update-CaInfo reads
    # the CA's certificate when the discovery gave none), so that one filled from another CA is never carried
    # along - even if the CA box has not lost the focus yet.
    Update-CaInfo
    # Schema v2/v3/v4 templates are stored in the AD CS CA database by OID (msPKI-Cert-Template-OID), not by
    # common name. Resolve the database value before calling ICertView, while keeping the template name for display.
    $tplQuery = [string]$tpl
    if ($tplQuery -ne '*' -and $script:archivalTemplates.ContainsKey($tplQuery)) {
        $tObj = $script:archivalTemplates[$tplQuery]
        if ($tObj.PSObject.Properties['DatabaseValue'] -and $tObj.DatabaseValue) {
            $tplQuery = [string]$tObj.DatabaseValue
        } elseif ($tObj.PSObject.Properties['SchemaVersion'] -and [int]$tObj.SchemaVersion -ge 2 -and $tObj.PSObject.Properties['Oid'] -and $tObj.Oid) {
            $tplQuery = [string]$tObj.Oid
        }
    }
    $restrict = if ($tpl -eq '*') { 'Disposition=20' } else { "Disposition=20;CertificateTemplate=$tplQuery" }
    $rows = Get-CertRows $cfg $restrict 'RequestID,SerialNumber,Subject,UPN,RequesterName,NotBefore,NotAfter,Disposition' ("Loading the certificates of $cfg (template $tpl)...")
    if ($null -eq $rows) {
        # Cancelled: the list on screen is the one that was there
        (C 'StatusText').Text = 'Loading the certificate list cancelled - the list is as it was.'
        return $false
    }
    $f = (C 'TxtDnFilter').Text
    if ($f) {
        $rows = @($rows | Where-Object {
            $_.Subject -like "*$f*" -or
            ($_.PSObject.Properties['UPN'] -and $_.UPN -like "*$f*") -or
            ($_.PSObject.Properties['RequesterName'] -and $_.RequesterName -like "*$f*") -or
            $_.SerialNumber -like "*$f*"
        })
    }
    $grid = C 'GridCerts'
    # The list is handed to the grid as one array (ItemsSource): the grid makes only the rows on screen.
    # (Adding them one by one, it was told about each row.) A new list is a new selection: nothing is picked.
    $script:syncingPicks = $true
    try {
        $grid.ItemsSource = $null
        $script:certRows = $rows
        $script:certTemplate = [string]$tpl
        $emptyCount = 0
        if ($rows) { foreach ($r in $rows) { if ([string]::IsNullOrWhiteSpace([string]$r.Subject)) { $emptyCount++ } } }
        $script:certEmptySubjectCount = $emptyCount
        Reset-PickedSelection
        $grid.ItemsSource = $rows
    } finally { $script:syncingPicks = $false }
    Update-CertSelectionText
    (C 'StatusText').Text = "Loaded $(@($rows).Count) certificate(s)"
    $script:certsCaConfig = $cfg       # the list now belongs to this CA configuration
    return $true
}

# --- the selection of page 4: kept here, the grid only shows it --------------------------------------
function Get-PickedCount { if ($script:picked) { $script:picked.Count } else { 0 } }
function Test-RowPicked($Row) { [bool]($Row -and $script:picked.Contains([string]$Row.SerialNumber)) }
function Touch-Picked { $script:pickedVersion++ }
function Get-PickedSerials { $script:selectedList.ToArray() }
function Paint-CertRow($Container) {
    # A picked row shows it with its background. A row the grid itself has selected (the one clicked last)
    # keeps the grid's own highlight - such a row is always picked too.
    if (-not $Container) { return }
    try {
        $bg = [System.Windows.Controls.DataGridRow]::BackgroundProperty
        if ($Container.IsSelected) { $Container.ClearValue($bg) }
        elseif (Test-RowPicked $Container.Item) { $Container.Background = $script:pickedBrush }
        else { $Container.ClearValue($bg) }
    } catch { }
}
function Paint-CertRowOf($Row) {
    if (-not $Row) { return }
    Paint-CertRow ((C 'GridCerts').ItemContainerGenerator.ContainerFromItem($Row))
}
function Paint-PickedRows { foreach ($container in $script:realizedCertRows) { Paint-CertRow $container } }
function Update-CertSelectionText {
    $n = @($script:certRows).Count
    $k = Get-PickedCount
    $tpl = [string]$script:certTemplate
    $emptyNote = if ($n -gt 0 -and $script:certEmptySubjectCount -gt 0) { " ($($script:certEmptySubjectCount) with empty subject)" } else { '' }
    if ($n -eq 0) { (C 'TxtCertInfo').Text = "Template '$tpl': no certificate found." }
    elseif ($k -eq 0) { (C 'TxtCertInfo').Text = "Template '$tpl': $n certificate(s)$emptyNote. Select the rows to migrate." }
    else { (C 'TxtCertInfo').Text = "Template '$tpl': $n certificate(s)$emptyNote; $k selected." }
}
function Reset-PickedSelection {
    # Nothing is picked. The serial numbers of the list get their place in it (the list is gone into once).
    $script:picked = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:selectedList = New-Object 'System.Collections.Generic.List[string]'
    $script:selectedAt = New-Object 'System.Collections.Generic.List[int]'
    $script:pickAnchor = $null
    $indexOf = New-Object 'System.Collections.Generic.Dictionary[string,int]'
    $rows = $script:certRows
    if ($rows) { for ($i = 0; $i -lt $rows.Count; $i++) { $indexOf[[string]$rows[$i].SerialNumber] = $i } }
    $script:loadIndexOf = $indexOf
    Touch-Picked
    Paint-PickedRows
}
function Add-Selected([string]$Serial, [int]$At) {
    # Into the ordered list, at the row's place in the list it was loaded in: found with a binary search over
    # the places, so that no change ever walks over the rows (35,000 of them: half a second a walk).
    $place = $script:selectedAt.BinarySearch($At)
    if ($place -ge 0) { return $false }
    $place = -$place - 1
    $script:selectedAt.Insert($place, $At)
    $script:selectedList.Insert($place, $Serial)
    return $true
}
function Remove-Selected([int]$At) {
    $place = $script:selectedAt.BinarySearch($At)
    if ($place -lt 0) { return $false }
    $script:selectedAt.RemoveAt($place)
    $script:selectedList.RemoveAt($place)
    return $true
}
function Set-RowPicked($Row, [bool]$On) {
    # One row, picked or not; the ordered list follows.
    if (-not $Row -or -not $script:loadIndexOf) { return }
    $serial = [string]$Row.SerialNumber
    $at = -1
    if (-not $script:loadIndexOf.TryGetValue($serial, [ref]$at)) { return }
    $changed = $false
    if ($On) {
        if ($script:picked.Add($serial)) { $null = Add-Selected $serial $at; $changed = $true }
    } elseif ($script:picked.Remove($serial)) {
        $null = Remove-Selected $at
        $changed = $true
    }
    if ($changed) { Touch-Picked; Paint-CertRowOf $Row; Update-CertSelectionText }
}
function Add-PickedRange([int]$From, [int]$To) {
    # The rows from index From to To of the list as it is shown are picked; the others stay as they are.
    # (A Shift+click: done here, because the grid would select the rows of the range one by one.)
    $grid = C 'GridCerts'
    $n = $grid.Items.Count
    if ($n -eq 0) { return }
    $From = [Math]::Max(0, [Math]::Min($n - 1, $From))
    $To = [Math]::Max(0, [Math]::Min($n - 1, $To))
    if ($From -gt $To) { $From, $To = $To, $From }
    $shown = if ($grid.Items.SortDescriptions.Count -eq 0) { $script:certRows } else { $grid.Items }     # as shown
    $added = New-Object 'System.Collections.Generic.List[object]'
    $at = -1
    for ($i = $From; $i -le $To; $i++) {
        $serial = [string]$shown[$i].SerialNumber
        if (-not $script:loadIndexOf.TryGetValue($serial, [ref]$at)) { continue }
        if ($script:picked.Add($serial)) { $added.Add([pscustomobject]@{ Serial = $serial; At = $at }) }
    }
    if ($added.Count -eq 0) { return }
    foreach ($a in $added) { $null = Add-Selected $a.Serial $a.At }
    Touch-Picked
    Paint-PickedRows
    Update-CertSelectionText
}
function Select-AllCertificates {
    $rows = $script:certRows
    $n = @($rows).Count
    if ($n -eq 0) { return }
    if ((Get-PickedCount) -eq $n) { (C 'StatusText').Text = "All $n certificate(s) are selected."; return $true }
    # Everything is computed first and put in place at the end: Cancel leaves the selection as it was.
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $list = New-Object 'System.Collections.Generic.List[string]'
    $places = New-Object 'System.Collections.Generic.List[int]'
    $done = Invoke-WithProgress -Verb 'Selecting' -Total $n -Chunk {
        param($from, $to)
        for ($i = $from; $i -lt $to; $i++) { $s = [string]$rows[$i].SerialNumber; $null = $set.Add($s); $list.Add($s); $places.Add($i) }
    }
    if (-not $done) {
        (C 'StatusText').Text = "Cancelled - the selection is as it was ($((Get-PickedCount)) certificate(s))."
        return $false
    }
    $script:picked = $set
    $script:selectedList = $list
    $script:selectedAt = $places
    Touch-Picked
    Paint-PickedRows
    Update-CertSelectionText
    (C 'StatusText').Text = "$n certificate(s) selected."
    return $true
}
function Clear-CertificateSelection {
    if ((Get-PickedCount) -eq 0) { return }
    $script:picked = New-Object 'System.Collections.Generic.HashSet[string]'
    $script:selectedList = New-Object 'System.Collections.Generic.List[string]'
    $script:selectedAt = New-Object 'System.Collections.Generic.List[int]'
    $script:pickAnchor = $null
    Touch-Picked
    Paint-PickedRows
    Update-CertSelectionText
    (C 'StatusText').Text = 'The selection is cleared.'
}
function New-ProgressDialog([string]$Message, [int]$Total, [switch]$Indeterminate) {
    # The progress window: what is going on and how far it is, and Cancel. Modal over the wizard's window
    # (its owner, which is disabled while it is open). -Indeterminate: the work cannot say how far it is.
    # Not shown here: Invoke-WithProgress and Get-CertRows do that.
    $main = [System.Windows.Window]::GetWindow((C 'GridCerts'))
    $dlg = New-Object System.Windows.Window
    if ($main.IsLoaded) { $dlg.Owner = $main }       # an owner is a window that was shown (the wizard's always was: the progress window comes up over it)
    $dlg.Title = $main.Title
    $dlg.WindowStartupLocation = 'CenterOwner'
    $dlg.ResizeMode = 'NoResize'
    $dlg.ShowInTaskbar = $false
    $dlg.SizeToContent = 'Height'
    $dlg.Width = 480
    $dlg.Background = $main.Background
    $dlg.FontFamily = $main.FontFamily
    $dlg.SetValue([System.Windows.Media.TextOptions]::TextFormattingModeProperty, [System.Windows.Media.TextFormattingMode]::Display)
    $panel = New-Object System.Windows.Controls.StackPanel
    $panel.Margin = '26,22,26,20'
    $text = New-Object System.Windows.Controls.TextBlock
    $text.Text = $Message
    $text.FontSize = 13.5
    $text.Foreground = '#1F2937'
    $text.TextWrapping = 'Wrap'
    $bar = New-Object System.Windows.Controls.ProgressBar
    $bar.Height = 8
    $bar.Minimum = 0
    $bar.Maximum = $Total
    $bar.IsIndeterminate = [bool]$Indeterminate
    $bar.Margin = '0,16,0,0'
    $cancel = New-Object System.Windows.Controls.Button
    $cancel.Content = 'Cancel'
    $cancel.Width = 96
    $cancel.HorizontalAlignment = 'Right'
    $cancel.Margin = '0,18,0,0'
    $cancel.Style = $main.FindResource('SecondaryButton')
    $cancel.IsCancel = $true                  # the button, Esc and the window's X all close it: each is a Cancel
    [void]$panel.Children.Add($text)
    [void]$panel.Children.Add($bar)
    [void]$panel.Children.Add($cancel)
    $dlg.Content = $panel
    [pscustomobject]@{ Window = $dlg; Text = $text; Bar = $bar; Main = $main }
}
function Invoke-WithProgress([string]$Verb, [int]$Total, [switch]$Quiet, [scriptblock]$Chunk) {
    # Runs $Chunk($from, $to) over the rows [0, $Total) in slices. Unless -Quiet is given, and with the window
    # shown and a long list (from 1,000 rows), a modal progress window is on top meanwhile - what is going on,
    # how far it is, and Cancel - and the slices are small enough for the window to repaint between them and
    # to take the Cancel. Returns $false when the operator cancelled: the caller computes into new collections
    # first and keeps the old ones then (nothing of a cancelled call is applied).
    $script:progressCancel = $false
    $dialog = $null
    $main = [System.Windows.Window]::GetWindow((C 'GridCerts'))
    if (-not $Quiet -and $Total -ge 1000 -and $main -and $main.IsVisible) {
        $dialog = New-ProgressDialog ('{0} {1:N0} certificate(s)...' -f $Verb, $Total) $Total
        $script:progressDone = $false
        $dialog.Window.Add_Closed({ if (-not $script:progressDone) { $script:progressCancel = $true } })
        $main.IsEnabled = $false                 # modal: nothing else can be started or changed meanwhile
        $dialog.Window.Show()
    }
    $cancelled = $false
    $chunks = 0
    $from = 0
    try {
        while ($from -lt $Total) {
            $to = [Math]::Min($Total, $from + 2000)
            & $Chunk $from $to
            $from = $to
            $chunks++
            if ($dialog) {
                $dialog.Text.Text = '{0} {1:N0} of {2:N0} certificate(s)...' -f $Verb, $to, $Total
                $dialog.Bar.Value = $to
                # let the window repaint and take what was clicked meanwhile
                $null = $dialog.Window.Dispatcher.Invoke([Action] { }, [System.Windows.Threading.DispatcherPriority]::ApplicationIdle)
            }
            if ($script:progressCancel -or ($script:progressCancelAfterChunks -ge 0 -and $chunks -ge $script:progressCancelAfterChunks)) { $cancelled = $true; break }
        }
    } finally {
        if ($dialog) {
            $script:progressDone = $true
            try { $dialog.Window.Close() } catch { }
            $main.IsEnabled = $true
        }
    }
    return -not $cancelled
}
function Set-CertSelectionFromGrid($Added, $Removed) {
    # The grid's own selection changed. It only ever holds the rows the operator clicked last (a script may
    # add rows to it): what it holds is picked and what it drops is not - with two exceptions, which need the
    # click or key the change came from ($script:gridGesture): a plain click or key means ONLY these rows,
    # and Ctrl+click turns the clicked row the other way round.
    if ($script:syncingPicks) { return }
    $g = $script:gridGesture
    $script:gridGesture = $null
    $Added = @($Added)
    $Removed = @($Removed)
    if ($g -and $g.Ctrl -and -not $g.Shift -and $g.Row) {
        if ($g.WasPicked) {
            Set-RowPicked $g.Row $false
            # The grid holds this row (Ctrl made it select it): it must not, it holds only picked rows. Asked to
            # drop a row it does not hold, a grid with 35,000 rows searched for it for seconds.
            $held = (C 'GridCerts').SelectedItems
            if ($held.Contains($g.Row)) {
                $script:syncingPicks = $true
                try { $null = $held.Remove($g.Row) } finally { $script:syncingPicks = $false }
            }
        } else { Set-RowPicked $g.Row $true }
    } elseif ($g -and -not $g.Shift) {
        Clear-CertificateSelection
        foreach ($r in $Added) { Set-RowPicked $r $true }
    } else {
        foreach ($r in $Removed) { Set-RowPicked $r $false }
        foreach ($r in $Added) { Set-RowPicked $r $true }
    }
    Update-CertSelectionText
}
function Find-CertGridRow($Source) {
    # The row of page 4's grid that what was clicked lies in (nothing: the click was elsewhere)
    $d = $Source
    while ($d) {
        if ($d -is [System.Windows.Controls.DataGridRow]) { return $d }
        $parent = $null
        try { $parent = [System.Windows.Media.VisualTreeHelper]::GetParent($d) } catch { $parent = $d.Parent }
        $d = $parent
    }
    $null
}
function Get-CertRowIndex($Row) {
    # The row's index in the list as it is shown (-1: it is not in it). A row on screen knows it; any row of
    # the list knows its place in the list as it was loaded - which is the shown one until a column is sorted.
    # (Not by walking the grid's items: 35,000 of them, most of a second for a row in the middle.)
    if (-not $Row) { return -1 }
    $grid = C 'GridCerts'
    $container = $grid.ItemContainerGenerator.ContainerFromItem($Row)
    if ($container) { return $container.GetIndex() }
    $at = -1
    if ($script:loadIndexOf -and $script:loadIndexOf.TryGetValue([string]$Row.SerialNumber, [ref]$at)) {
        if ($grid.Items.SortDescriptions.Count -eq 0) { return $at }
    }
    return $grid.Items.IndexOf($Row)
}
function Invoke-CertGridClick($Row, [bool]$Ctrl, [bool]$Shift) {
    # A click on a row of page 4, before the grid acts on it (PreviewMouseLeftButtonDown). Returns $true when
    # the wizard handled the click itself: the grid must then leave its own selection alone.
    if (-not $Row) { return $false }
    $index = Get-CertRowIndex $Row
    if ($Shift) {
        # The range from the row the last click was on (or from this row, when there was none). Done here: the
        # grid would select the rows of the range one by one.
        $from = if ($null -ne $script:pickAnchor) { [int]$script:pickAnchor } else { $index }
        Add-PickedRange $from $index
        $script:pickAnchor = $index
        return $true
    }
    # what the grid's selection event is about to be told (Set-CertSelectionFromGrid)
    $script:gridGesture = @{ Row = $Row; Ctrl = $Ctrl; Shift = $false; WasPicked = (Test-RowPicked $Row) }
    if (-not $Ctrl) { $script:pickAnchor = $index }
    # a click that changes nothing in the grid's selection raises no event: the note is not left for the next one
    [void](C 'GridCerts').Dispatcher.BeginInvoke([Action] { $script:gridGesture = $null }, [System.Windows.Threading.DispatcherPriority]::ApplicationIdle)
    return $false
}
function Invoke-CertGridKey([string]$Key, [bool]$Ctrl, [bool]$Shift) {
    # A key of page 4's grid, before the grid acts on it (PreviewKeyDown). Returns $true when the wizard
    # handled the key: the grid must then leave its own selection alone.
    if ($Ctrl -and -not $Shift -and $Key -eq 'A') { [void](Select-AllCertificates); return $true }
    if ($Key -notin 'Up', 'Down', 'PageUp', 'PageDown', 'Home', 'End', 'Space') { return $false }
    $row = (C 'GridCerts').CurrentItem
    if ($Shift -and $Key -in 'Home', 'End') {
        # To the first or the last row, from the row the cursor is on (or the last one clicked): done here,
        # the grid would select every row in between.
        $index = if ($row) { Get-CertRowIndex $row } elseif ($null -ne $script:pickAnchor) { [int]$script:pickAnchor } else { -1 }
        if ($index -lt 0 -or (C 'GridCerts').Items.Count -eq 0) { return $false }
        $end = if ($Key -eq 'End') { (C 'GridCerts').Items.Count - 1 } else { 0 }
        Add-PickedRange $index $end
        return $true
    }
    if ($row) {
        $script:gridGesture = @{ Row = $row; Ctrl = $Ctrl; Shift = $Shift; WasPicked = (Test-RowPicked $row) }
        if (-not $Ctrl -and -not $Shift) { $script:pickAnchor = Get-CertRowIndex $row }
        [void](C 'GridCerts').Dispatcher.BeginInvoke([Action] { $script:gridGesture = $null }, [System.Windows.Threading.DispatcherPriority]::ApplicationIdle)
    }
    return $false
}

# --- Step 5: summary ---------------------------------------------------------------
function Build-Summary {
    # The selection is what the grid shows selected - unless the certificates of a run that did not end were
    # taken over: then they are the selection (this session has no grid list for them).
    if (-not $script:takeover) {
        # read again from the list only when the selection changed since the last time (a run key costs a string of every serial)
        if ($script:selectedFromVersion -ne $script:pickedVersion) {
            $script:selected = $script:selectedList.ToArray()
            $script:selectedFromVersion = $script:pickedVersion
            $script:selectedVersion++
        }
    }
    $sel = (C 'GridClientCert').SelectedItem
    $tca = (C 'CmbTargetCa').SelectedItem
    $lines = @(
        "Source CA        : $((C 'CmbSourceCa').Text)",
        "Source issuer DN : $((C 'TxtIssuerDn').Text)",
        "KRA certificates : $((C 'GridKra').Items.Count)",
        "EJBCA URL        : $((C 'TxtBaseUri').Text)",
        "Client cert      : $(if ($sel) { $sel.Subject + ' (' + $sel.Thumbprint + ')' } else { '(none)' })",
        "Target CA        : $(if ($tca) { $tca.Name } else { '(none)' })",
        # (each parenthesised: inside the array a comma binds tighter than +, and the value would become a line of its own)
        ("Certificates     : $($script:selected.Count) selected" + $(if ($script:takeover) { " (taken over from the run of $($script:takeover.When) that did not end)" } else { '' })),
        # Keys go in over REST: nothing is staged and no EJBCA command line is run. When that API is off the run is
        # refused and the operator is asked to have it switched on - the wizard does not take to the command line.
        'Import method    : REST (bulk, in memory: no keystore is staged, no EJBCA command line is run)',
        ('REST API         : ' + $(if (Test-RestOff) { "SWITCHED OFF - a run is refused until an EJBCA administrator switches it on (step 3: 'Check EJBCA / detect target CA' says how)" }
                                     elseif ($script:caList -and $script:caList.Key -eq (Get-TargetKey)) { 'enabled' }
                                     else { 'not checked yet (step 3: Check EJBCA / detect target CA)' })),
        ('Key recovery     : ' + $(if (Test-KeyRecoveryRefused) {
                                         if ($script:keyRecovery.Result.Enabled -eq $false) { 'SWITCHED OFF - a run is refused until Enable Key Recovery is turned on in EJBCA System Configuration (step 3)' }
                                         else { 'NOT AUTHORIZED (/ra_functionality/keyrecovery) - a run is refused (step 3)' }
                                     } elseif ($script:keyRecovery -and $script:keyRecovery.Key -eq (Get-TargetKey)) {
                                         if ($script:keyRecovery.Result.Enabled -eq $true) { 'enabled in EJBCA System Configuration' } else { 'not known (EJBCA did not answer conclusively)' }
                                     } else { 'not checked yet (step 3: Check EJBCA / detect target CA)' }))
    )
    # What the last config check said about exactly these inputs (no network); nothing, if there was none.
    $issuer = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
    $v = Get-TargetVerdict
    $lines += "Target CA check  : " + $(if (-not $issuer) { 'no source issuer DN known - enter it on page 1; nothing can be migrated without it' }
                                        elseif ($v) { "$($v.Verdict) - $($v.Reason)" }
                                        else { 'not run yet (step 3: Check EJBCA / detect target CA)' })
    $lines += "EJBCA's own      : " + $(if (Test-RevokeRefused) { 'a run is refused - this certificate may not revoke on EJBCA (step 3)' }
                                        elseif (Test-RecoveryCertificateRefused) { "a run is refused - the end entity profile '$(Get-RunEeProfile)' would fail every recovery (step 3, Recovery certificate)" }
                                        elseif ((Test-RecoveryCertificateCurrent) -and $script:recoveryCertificate.Result.ReuseOldCertificate) { 'none is issued for a recovery - the end entity profile reuses the original certificate' }
                                        elseif (-not (Test-RevokeOn)) { 'LEFT VALID - the revocation is unticked: the certificate EJBCA issues for each key is not revoked; the run grid, the journal and the run log name every one' }
                                        else { 'the certificate EJBCA issues for each recovery is revoked again' })
    if ([bool](C 'ChkDryRun').IsChecked) { $lines += 'Mode             : DRY RUN - read-only checks, nothing is imported' }
    $workers = Get-RunWorkers
    $lines += 'Parallel checks  : ' + $(if ($null -ne $workers) { "$workers worker(s) verify the keys after the import (more is faster until EJBCA's processors are full)" }
                                        else { "NOT A WHOLE NUMBER FROM 1 TO 64 ('$(([string](C 'TxtWorkers').Text).Trim())') - a run is refused until the box below says how many" })
    if ($script:dryReport.Count -gt 0 -and $script:dryKey -eq (Get-RunKey)) {
        if ($script:dryRevokeOn -eq (Test-RevokeOn)) { $lines += ''; $lines += $script:dryReport }
        else { $lines += ''; $lines += "The dry run was made with the revocation $(if ($script:dryRevokeOn) { 'on' } else { 'off' }): its line 'Revoke right' is not that of this run - dry-run again." }
    }
    if ($script:sweepReport.Count -gt 0 -and $script:sweepKey -eq (Get-SweepKey)) { $lines += ''; $lines += $script:sweepReport }
    (C 'TxtSummary').Text = ($lines -join "`r`n")
    Update-UnfinishedRunPanel
    [void](Update-RunButtons)
}

# --- the sweep: what an interrupted run left on EJBCA (on demand; it asks before repairing) -----------------
# The certificates it is about: those of the last run of this session when there was one, else the selection.
function Get-SweepSerials {
    if ($script:runSerials.Count -gt 0) { return @($script:runSerials) }
    @($script:selected)
}
function Get-SweepKey {
    if (@($script:runSerials).Count -gt 0) { return (Get-TargetKey) + "`n" + (Join-Serials $script:runSerials $script:runSerialsVersion 'sweep-run') }
    (Get-TargetKey) + "`n" + (Join-Serials $script:selected $script:selectedVersion 'sweep-selection')
}
function Get-SweepRepairText($Report) {
    # One sentence per thing a repair does, so that the question says exactly what will happen.
    $what = @()
    if ($Report.LeftoverCertificates -gt 0) { $what += "revoke the {0} certificate(s) EJBCA issued for a recovery and never revoked" -f $Report.LeftoverCertificates }
    if ($Report.ReArmed -gt 0) { $what += "put {0} end entit{1} back to ""generated"" (left re-armed by a recovery that did not end)" -f $Report.ReArmed, $(if ($Report.ReArmed -eq 1) { 'y' } else { 'ies' }) }
    ($what -join ' and ')
}
function Format-SweepReport($Report, [bool]$Repaired) {
    $lines = @('--- sweep of EJBCA (what a run that did not end may have left) ---')
    $lines += ("{0} certificate(s) checked: {1} end entit{2} on EJBCA, {3} not imported." -f $Report.Entries, $Report.Present, $(if ($Report.Present -eq 1) { 'y is' } else { 'ies are' }), $Report.NotImported)
    $lines += ("end entities not ""generated"": {0}; certificates EJBCA issued for a recovery and still valid: {1} (left valid on purpose: {2}); to look at, not touched: {3}" -f `
        $Report.ReArmed, $Report.LeftoverCertificates, $Report.KeptCertificates, $Report.UnknownCertificates)
    if ($Repaired) {
        $lines += ("repaired: {0} certificate(s) revoked, {1} end entit{2} put back to generated; not repaired: {3}. The imported originals were not touched." -f `
            $Report.Revoked, $Report.Locked, $(if ($Report.Locked -eq 1) { 'y' } else { 'ies' }), @($Report.Failed).Count)
        foreach ($f in @($Report.Failed) | Select-Object -First 10) { $lines += "  not repaired: $f" }
    } elseif (($Report.LeftoverCertificates + $Report.ReArmed) -gt 0) {
        $lines += 'NOTHING WAS CHANGED: this was the check. Repairing revokes those certificates and puts those end entities back to generated.'
        foreach ($f in @($Report.Findings) | Select-Object -First 10) {
            if ($f.Error) { $lines += "  $($f.Username): not checked - $($f.Error)" }
            else {
                $what = @()
                if ($f.ReArmed) { $what += "end entity in state $($f.Status)" }
                if (@($f.Leftovers).Count -gt 0) { $what += 'valid: ' + ((@($f.Leftovers) | ForEach-Object { ([string]$_).Substring(0, [Math]::Min(16, ([string]$_).Length)) }) -join ', ') }
                if (@($f.Unknown).Count -gt 0) { $what += 'to look at: ' + (@($f.Unknown) -join ', ') }
                $lines += ("  {0}{1}: {2}" -f $f.Used, $(if ($f.Renamed) { " (planned as $($f.Username))" } else { '' }), ($what -join '; '))
            }
        }
        if (@($Report.Findings).Count -gt 10) { $lines += "  ... (the first 10 are listed; the journal of that run has every key)" }
    } else {
        $lines += 'nothing to repair (certificates left valid on purpose are not touched by a repair).'
    }
    if ($Report.Errors -gt 0) { $lines += ("{0} certificate(s) could not be checked." -f $Report.Errors) }
    $lines
}
function Start-Sweep([bool]$Repair) {
    # Never while something else is in flight; on demand only - no run starts a sweep by itself.
    if ($script:sweep) { (C 'StatusText').Text = 'A sweep is in progress - wait for it to finish.'; return $false }
    if ($script:run -and -not $script:runDone) { (C 'StatusText').Text = 'A run is in progress - wait for it to finish or press Cancel.'; return $false }
    $serials = @(Get-SweepSerials)
    if ($serials.Count -eq 0) { (C 'StatusText').Text = 'Nothing to check: no certificates selected.'; return $false }
    $sel = (C 'GridClientCert').SelectedItem
    if (-not $sel) { (C 'StatusText').Text = 'Pick a client certificate first (step 2).'; return $false }
    $issuer = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
    if (-not $issuer) { (C 'StatusText').Text = 'Enter the source issuer DN first (page 1).'; return $false }
    $entries = @($serials | ForEach-Object { [pscustomobject]@{ EjbcaUsername = ('mig-' + (($_ -replace '[^A-Za-z0-9]', '-').ToLowerInvariant())); SerialNumber = [string]$_; IssuerDn = $issuer } })
    # Certificates a run left valid on purpose (-KeepIssuedCertificate) are never repaired: those of the run of this
    # session, and those of a run that did not end when its certificates were taken over.
    $kept = @(Get-KeptSerialsOfRun)
    if ($script:takeover) { $kept += @($script:takeover.KeptSerials) }
    $params = @{ ModulePath = $ModulePath; Thumbprint = [string]$sel.Thumbprint; BaseUri = (C 'TxtBaseUri').Text; AllowUntrusted = [bool](C 'ChkUntrusted').IsChecked
                 Entries = $entries; Repair = $Repair; Parallel = $script:sweepParallel; KeptSerials = @($kept | Where-Object { $_ }) }
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript($sweepScript).AddArgument($params)
        $script:sweep = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Repair = $Repair; Serials = $serials }
    } catch {
        $script:sweep = $null
        (C 'StatusText').Text = "The sweep could not start: $($_.Exception.Message)"
        return $false
    }
    (C 'StatusText').Text = $(if ($Repair) { 'Repairing what an interrupted run left on EJBCA...' } else { 'Checking EJBCA for what an interrupted run left (nothing is changed)...' })
    $timer.Start()
    return $true
}
function Get-KeptSerialsOfRun {
    # Certificates the run of THIS session left valid on purpose (-KeepIssuedCertificate): a repair leaves them alone.
    @(Get-KeptValidKeys | ForEach-Object { [string]$_.IssuedCertificateSerial } | Where-Object { $_ })
}
function Confirm-SweepRepair($Report) {
    # Asked before anything is repaired. Nobody can answer in a headless run: nothing is repaired then.
    $what = Get-SweepRepairText $Report
    if (-not $what) { return $false }
    if ($script:sweepConfirmOverride) { return [bool](& $script:sweepConfirmOverride $Report) }
    if ($NoShow) { return $false }
    $text = @(
        'A run that did not end left this on EJBCA for the certificates in question:',
        "  - $($Report.LeftoverCertificates) certificate(s) EJBCA issued for a recovery and never revoked",
        "  - $($Report.ReArmed) end entit$(if ($Report.ReArmed -eq 1) { 'y' } else { 'ies' }) not ""generated"" (left re-armed)",
        '',
        "Repair it now? The wizard will $what.",
        'The imported original certificates are never touched. What is done goes to the journal of this session.',
        '',
        '(Certificates a run left valid on purpose are not touched.)'
    ) -join "`r`n"
    $answer = [System.Windows.MessageBox]::Show($window, $text, 'Repair what an interrupted run left', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    return ($answer -eq [System.Windows.MessageBoxResult]::Yes)
}
function Update-Sweep {
    # One timer tick: collects the sweep that finished, shows its report, and asks before repairing. Returns $true while in flight.
    $q = $script:sweep
    if (-not $q) { return $false }
    if (-not $q.Handle.IsCompleted) { return $true }
    $script:sweep = $null
    $r = $null
    $errs = @()
    try { $o = @($q.PS.EndInvoke($q.Handle)); if ($o.Count -gt 0) { $r = $o[-1] } } catch { $errs += $_.Exception.Message }
    $errs += @($q.PS.Streams.Error | ForEach-Object { $_.ToString() })
    $q.PS.Dispose()
    $script:sweepKey = Get-SweepKey
    if (-not $r) {
        $script:sweepReport = @('--- sweep of EJBCA ---', 'The sweep itself failed:', ($errs -join '; '))
        (C 'StatusText').Text = 'The sweep failed - see the summary'
    } elseif ($q.Repair) {
        $script:sweepReport = Format-SweepReport $r $true
        (C 'StatusText').Text = $(if (@($r.Failed).Count -gt 0) { "Repaired: $($r.Revoked) certificate(s) revoked, $($r.Locked) end entit$(if ($r.Locked -eq 1) { 'y' } else { 'ies' }) put back to generated; $($r.Failed.Count) not repaired - see the summary" }
                                                   else { "Repaired: $($r.Revoked) certificate(s) revoked, $($r.Locked) end entit$(if ($r.Locked -eq 1) { 'y' } else { 'ies' }) put back to generated" })
    } else {
        $script:sweepReport = Format-SweepReport $r $false
        $toRepair = $r.LeftoverCertificates + $r.ReArmed
        if ($toRepair -gt 0) {
            (C 'StatusText').Text = "The sweep found $toRepair thing(s) to repair - see the summary"
            if (Confirm-SweepRepair $r) { return (Start-Sweep $true) }
        } else {
            (C 'StatusText').Text = 'The sweep found nothing to repair'
        }
    }
    if ($script:step -eq 4) { Build-Summary; Set-SummaryStatus }
    return $false
}

# --- a run of an earlier session that did not end -------------------------------------------------
# Every run writes a journal (the wizard creates it before the child starts, with the plan and the source CA in its
# header); a run that ENDS - completed, failed or cancelled - also writes its run log, which names the journal. A journal
# that no run log names belongs to a run that did not end: the wizard was closed or killed, the machine went down. Such
# a run may have left a certificate of EJBCA's valid and an end entity re-armed, and its certificates can be taken over
# here to sweep them or to run them again. (Files older than a day go with the housekeeping of every run.)
function Find-UnfinishedRuns {
    $temp = [System.IO.Path]::GetTempPath()
    $logged = @{}
    foreach ($l in @(Get-ChildItem -LiteralPath $temp -Filter 'pkimig-gui-*.log' -File -ErrorAction SilentlyContinue)) {
        try { foreach ($m in [regex]::Matches([System.IO.File]::ReadAllText($l.FullName), 'journal\s*:\s*(\S+)')) { $logged[$m.Groups[1].Value.ToLowerInvariant()] = $true } } catch { }
    }
    $runs = New-Object System.Collections.Generic.List[object]
    foreach ($j in @(Get-ChildItem -LiteralPath $temp -Filter 'pkimig-gui-*.jsonl' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)) {
        if ($script:journal -and ($j.FullName -eq $script:journal)) { continue }                # the run of this session
        if ($logged.ContainsKey($j.FullName.ToLowerInvariant())) { continue }
        try { $first = Get-Content -LiteralPath $j.FullName -TotalCount 1 -ErrorAction Stop | ConvertFrom-Json } catch { continue }
        $planPath = [string]$first.PlanPath
        if (-not $planPath -or -not (Test-Path -LiteralPath $planPath)) { continue }           # a run of an older version, or its plan is gone
        $serials = @(Import-Csv -LiteralPath $planPath -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.SearchToken } | Where-Object { $_ })
        if ($serials.Count -eq 0) { continue }
        $finished = 0
        $kept = New-Object System.Collections.Generic.List[string]
        try {
            foreach ($line in [System.IO.File]::ReadLines($j.FullName)) {
                if ($line -match '"RecordType":"Result"' -and $line -match '"Status":"(Completed|AlreadyDelivered)"') { $finished++ }
                # (not "elseif": a certificate left valid on purpose is in a Completed record)
                if ($line -match '"IssuedCertificateKept":true' -and $line -match '"IssuedCertificateSerial":"([0-9A-Fa-f]+)"') { $kept.Add($Matches[1]) }
            }
        } catch { }
        $runs.Add([pscustomobject]@{ Journal = $j.FullName; When = ([datetime]$first.CreatedUtc).ToLocalTime(); SourceCa = [string]$first.SourceCa
                                     IssuerDn = [string]$first.IssuerDn; Selected = [int]$first.Selected; Serials = $serials
                                     Finished = $finished; KeptSerials = $kept.ToArray() })
        if ($runs.Count -ge 3) { break }
    }
    , $runs.ToArray()
}
function Update-UnfinishedRunPanel {
    # The newest run that did not end and is not taken over yet; or the one that was taken over.
    $run = @($script:unfinishedRuns | Where-Object { -not $script:takeover -or $_.Journal -ne $script:takeover.Journal }) | Select-Object -First 1
    (C 'PanelUnfinishedRun').Visibility = if ($run -or $script:takeover) { 'Visible' } else { 'Collapsed' }
    (C 'BtnUnfinishedRun').Visibility = if ($run) { 'Visible' } else { 'Collapsed' }
    if ($run) {
        (C 'TxtUnfinishedRun').Text = ("A run of {0} with {1} certificate(s) did not end ({2} finished) - the wizard was closed or the machine went down. Take its certificates over to check EJBCA for what that run left, or to run them again." -f `
            $run.When.ToString('yyyy-MM-dd HH:mm'), $run.Selected, $run.Finished)
    } elseif ($script:takeover) {
        (C 'TxtUnfinishedRun').Text = ("Selected now: the {0} certificate(s) of the run of {1} that did not end ({2} finished then). Check EJBCA for what that run left, or run again - keys that were completed are recognised and recovered once more." -f `
            $script:takeover.Selected, $script:takeover.When.ToString('yyyy-MM-dd HH:mm'), $script:takeover.Finished)
    }
}
function Use-UnfinishedRun {
    $run = @($script:unfinishedRuns | Where-Object { -not $script:takeover -or $_.Journal -ne $script:takeover.Journal }) | Select-Object -First 1
    if (-not $run) { return $false }
    if ($script:run -and -not $script:runDone) { (C 'StatusText').Text = 'A run is in progress - wait for it to finish or press Cancel.'; return $false }
    $script:takeover = $run
    $script:selected = @($run.Serials)
    $script:selectedVersion++
    # again with the same source CA and issuer DN as the run that did not end
    if ($run.SourceCa) { (C 'CmbSourceCa').Text = $run.SourceCa }
    if ($run.IssuerDn) { Set-IssuerDn $run.IssuerDn 'typed' }
    $script:sweepReport = @()
    Build-Summary
    Set-SummaryStatus
    (C 'StatusText').Text = "The $($run.Selected) certificate(s) of the run of $($run.When.ToString('yyyy-MM-dd HH:mm')) that did not end are selected (summary page). Check EJBCA for what that run left, or run again."
    return $true
}

# --- the run ------------------------------------------------------------------------
# The child returns the script's exit code as its last output value.
$runScript = 'param($ScriptPath,$ModulePath,$RunParams); & $ScriptPath @RunParams; if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { 0 }'
$reconScript = @'
param($p)
$ErrorActionPreference = 'Stop'
Import-Module $p.ModulePath -Force
$c = Resolve-ClientCertificate -Thumbprint $p.Thumbprint -RequirePrivateKey
Test-EjbcaMigrationState -BaseUri $p.BaseUri -ClientCertificate $c -Entries $p.Entries -AllowUntrustedCertificate:$p.AllowUntrusted
'@
$dryScript = @'
param($p)
$ErrorActionPreference = 'Stop'
Import-Module $p.ModulePath -Force
$c = Resolve-ClientCertificate -Thumbprint $p.Thumbprint -RequirePrivateKey
$splat = @{
    AdcsCaConfig = $p.AdsCaConfig; SerialNumbers = $p.Serials; IssuerDn = $p.IssuerDn; BaseUri = $p.BaseUri
    EeProfile = $p.EeProfile
    ClientCertificate = $c; AllowUntrustedCertificate = [bool]$p.AllowUntrusted; KraStoreLocation = 'CurrentUser'; TimeoutSeconds = 60
}
if ($p.Transport) { $splat['Transport'] = $p.Transport } else { $splat['RequireRestImport'] = $true }
if ($p.KeepIssuedCertificate) { $splat['KeepIssuedCertificate'] = $true }
Test-PkiMigrationPreflight @splat
'@
# The placeholder CA is created in the background: the EJBCA CLI starts a JVM and generates keys.
$caCreateScript = @'
param($p)
$ErrorActionPreference = 'Stop'
Import-Module $p.ModulePath -Force
$c = Resolve-ClientCertificate -Thumbprint $p.Thumbprint -RequirePrivateKey
New-EjbcaPlaceholderCa -CaName $p.CaName -SubjectDn $p.SubjectDn -KeySize $p.KeySize -ValidityDays $p.ValidityDays `
    -Transport $p.Transport -BaseUri $p.BaseUri -ClientCertificate $c -AllowUntrustedCertificate:$p.AllowUntrusted -TimeoutSeconds 300
'@
# The sweep of EJBCA (read-only unless -Repair): on the runspaces of the module, which get the client certificate by thumbprint.
$sweepScript = @'
param($p)
$ErrorActionPreference = 'Stop'
Import-Module $p.ModulePath -Force
Invoke-PkiMigrationSweep -Entries $p.Entries -KeptSerials $p.KeptSerials -Repair:([bool]$p.Repair) -Parallel $p.Parallel -BaseUri $p.BaseUri `
    -ClientCertificateThumbprint $p.Thumbprint -AllowUntrustedCertificate:([bool]$p.AllowUntrusted) -TimeoutSeconds 120
'@

# --- the time a run still needs (the run page's "About ... left") -----------------------------------------
function ConvertTo-UtcTime($Text) {
    # A journal record's time (ISO 8601, UTC) as a DateTime of the kind Utc
    [datetime]::Parse([string]$Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
}
function Format-RunDuration($Span) {
    # A length of time as the run page says it: "45 s", "12 min", "2 h 05 min", "1 d 3 h"
    $s = [Math]::Max(0, [int][Math]::Round($Span.TotalSeconds))
    if ($s -lt 50) { return "$s s" }
    if ($s -lt 86400) {
        $m = [int][Math]::Round($s / 60.0, [MidpointRounding]::AwayFromZero)
        if ($m -lt 60) { return "$m min" }
        $h = [Math]::Floor($m / 60.0)
        $m = $m % 60
        if ($m -eq 0) { return "$h h" }
        return ('{0} h {1:00} min' -f $h, $m)
    }
    $d = [Math]::Floor($s / 86400.0)
    $h = [Math]::Floor(($s % 86400) / 3600.0)
    return "$d d $h h"
}
function Format-RunClock([datetime]$Local) {
    if ($Local.Date -eq (Get-Date).Date) { return $Local.ToString('HH:mm') }
    return $Local.ToString('MM-dd HH:mm')
}
function Get-ChecksSecondsLeft($S, [int]$Done, [int]$Workers) {
    # How long the keys still to be checked need. The workers check in batches: each takes one key, all finish
    # almost together, each takes the next. The FIRST batch is slow - every worker starts up in it (in the lab
    # 7 to 10 s against about 2 s for the later ones) - so it is left out: what one batch takes is counted from the
    # first finished key on. What is in flight now arrives one batch after the latest finished key.
    # ($Workers: how many keys are in flight at once - the worker count, or the whole run when it is shorter.)
    $batch = [int][Math]::Ceiling($Done / $Workers)
    $batches = [int][Math]::Ceiling(([int]$S.Total) / $Workers)
    if ($batch -ge 2) { $per = ($S.LastFinishedAt - $S.FirstFinishedAt).TotalSeconds / ($batch - 1) }
    else { $per = ($S.LastFinishedAt - $S.ChecksStart).TotalSeconds }       # the first batch is still arriving: what one check took is all there is
    if ($per -lt 0) { $per = 0 }
    $left = ($batches - $batch) * $per - ($S.Now - $S.LastFinishedAt).TotalSeconds
    if ($left -lt 0) { $left = 0 }
    $left
}
function Get-RunEstimate($S) {
    # How long the run still needs, from what its journal has shown so far, phase by phase (Marek,
    # 2026-11-30: "add ETA information updated every time progress bar updates"). One average over the whole
    # run would be far out: reading the keys from AD CS takes a few per cent of the time and half of the bar.
    # $S (times UTC): Total, Done, Distinct, Started, Now, Recovered (the way-point records of the reading),
    # ReadingStart, ReadingMark (the last of them), ChecksStart (the import is over: the checks begin),
    # FirstFinishedAt, LastFinishedAt (the first and the latest key finished), Workers,
    # PriorCheckSeconds (what a key's check took in the last run of this session, with as many workers).
    # Returns ToRead, ToCheck, Reading, Checks, Left (TimeSpans, or $null for what is not known), Sure (the
    # checks are measured, not a guess) and Why (what the guess rests on).
    $total = [int]$S.Total
    $done = [int]$S.Done
    $r = @{ ToRead = 0; ToCheck = 0; Reading = $null; Checks = $null; Left = $null; Sure = $false; Why = $null }
    if ($total -le 0) { return $r }
    $r.ToCheck = [Math]::Max(0, $total - $done)
    $r.ToRead = [Math]::Max(0, $total - [int]$S.Distinct)
    # 1. the keys still to be read from AD CS: one every as long as the ones so far took, from the first to the
    #    last (two say it; with one the start of the run would be taken for the reading of a key)
    if ($r.ToRead -gt 0 -and [int]$S.Recovered -ge 2 -and -not $S.ChecksStart) {
        $per = ($S.ReadingMark - $S.ReadingStart).TotalSeconds / ([int]$S.Recovered - 1)
        if ($per -gt 0) { $r.Reading = [TimeSpan]::FromSeconds($r.ToRead * $per) }
    }
    # 2. the keys still to be checked: batch by batch as the workers go (Get-ChecksSecondsLeft), or what one
    #    took in the last run, or nothing - not known until the checks begin
    if ($r.ToCheck -gt 0) {
        if ($S.ChecksStart -and $done -gt 0 -and $S.Now -gt $S.ChecksStart -and $S.LastFinishedAt) {
            $atOnce = [Math]::Max(1, [Math]::Min([int]$S.Workers, $total))
            $r.Checks = [TimeSpan]::FromSeconds((Get-ChecksSecondsLeft $S $done $atOnce))
            # the first batch says how long ONE check takes, not how fast the run goes: ten keys, and the batch
            # after it, make a measurement (a run with fewer than ten keys is over in a moment: it stays "an estimate")
            $r.Sure = ($done -ge 10) -and ($done -gt $atOnce)
            if (-not $r.Sure) { $r.Why = 'only {0} key(s) finished so far' -f $done }
        } elseif ($S.PriorCheckSeconds) {
            $r.Checks = [TimeSpan]::FromSeconds($r.ToCheck * $S.PriorCheckSeconds)
            $r.Why = 'the checks at the rate of this session''s last run'
        }
    }
    $ticks = 0
    if ($null -ne $r.Reading) { $ticks += $r.Reading.Ticks }
    if ($null -ne $r.Checks) { $ticks += $r.Checks.Ticks }
    if ($null -ne $r.Reading -or $null -ne $r.Checks) { $r.Left = [TimeSpan]::FromTicks($ticks) }
    return $r
}
function Format-RunEta($S) {
    # What the run page says about the time left (Get-RunEstimate; $S.ClockNow is the local time the "ready at"
    # is counted from - the tests give it, otherwise it is now).
    $total = [int]$S.Total
    $done = [int]$S.Done
    if ($S.Finished) { return 'Finished in ' + (Format-RunDuration ($S.Now - $S.Started)) }
    if ($total -gt 0 -and $done -ge $total) { return 'Every key is finished - the run is ending' }
    $e = Get-RunEstimate $S
    $clockNow = if ($S.ContainsKey('ClockNow') -and $S.ClockNow) { $S.ClockNow } else { Get-Date }
    $ready = ''
    if ($null -ne $e.Left) { $ready = Format-RunClock ($clockNow.ToUniversalTime().Add($e.Left).ToLocalTime()) }
    if ($null -ne $e.Reading) {
        # keys are still being read from AD CS
        if ($null -ne $e.Checks) {
            return ('About {0} left - ready at {1} ({2} for the {3} key(s) still to be read from AD CS, then about {4} for the checks, at the rate of this session''s last run)' -f
                (Format-RunDuration $e.Left), $ready, (Format-RunDuration $e.Reading), $e.ToRead, (Format-RunDuration $e.Checks))
        }
        return ('About {0} until every key is read from AD CS ({1} key(s) still to go); the import into EJBCA and the checks after it come on top - their time is not known until they begin' -f
            (Format-RunDuration $e.Reading), $e.ToRead)
    }
    if ($e.ToRead -gt 0 -and -not $S.ChecksStart) { return 'Time left: not known yet - the run is starting' }       # keys are still being read, and nothing says how fast
    if ($null -ne $e.Checks) {
        if ($e.Sure) { return 'About ' + (Format-RunDuration $e.Left) + ' left - ready at ' + $ready }
        return 'About ' + (Format-RunDuration $e.Checks) + ' left - ready at ' + $ready + ' (still an estimate: ' + $e.Why + ')'
    }
    if ($S.ChecksStart) { return 'The keys are imported and the first checks are running - their time is known in a moment' }
    if ($e.ToRead -eq 0 -and [int]$S.Recovered -gt 0) { return 'The keys are being imported into EJBCA; the time of the checks after it is not known until they begin' }
    return 'Time left: not known yet - the run is starting'
}
function Update-RunEta {
    # Puts the estimate of the time left on the run page (nothing when no run is on). Nothing here may stop the
    # progress display: it is called outside the timer's try by the Cancel button too.
    if (-not $script:run) { return }
    try {
        $run = $script:run
        $prior = $null
        if ($script:priorCheck -and $run.Workers -and $script:priorCheck.Workers -eq $run.Workers) { $prior = $script:priorCheck.SecondsPerKey }
        $S = @{ Total = $run.Total; Done = $script:finished.Count; Distinct = $script:seen.Count
                Started = $run.Started.ToUniversalTime(); Now = (Get-Date).ToUniversalTime()
                Recovered = [int]$run.Recovered; ReadingStart = $run.ReadingStart; ReadingMark = $run.ReadingMark; ChecksStart = $run.ChecksStart
                FirstFinishedAt = $run.FirstFinishedAt; LastFinishedAt = $run.LastFinishedAt; Workers = $run.Workers
                PriorCheckSeconds = $prior; Finished = [bool]$script:runDone }
        (C 'RunEta').Text = Format-RunEta $S
    } catch { }
}
function Update-RunProgress {
    # Reads only what was appended to the journal since the last tick, so the cost of a tick does not
    # grow with the length of the run.
    if (-not $script:journal) { return }
    try { $tail = Get-PkiMigrationJournalTail -Path $script:journal -Offset $script:journalOffset } catch { return }
    $script:journalOffset = $tail.Offset
    # The way of the run, for the estimate of the time left: when the reading from AD CS began and went on, and
    # when the import was over (the last of its records: the checks begin).
    $run = $script:run
    if ($run) {
        # (The Cancel button calls this function outside the timer's try: nothing here may throw.)
        try {
            foreach ($rec in $tail.Records) {
                $type = [string]$rec.RecordType
                if ($type -eq 'Import') { $run.ChecksStart = ConvertTo-UtcTime $rec.TimestampUtc }
                elseif ($type -eq 'Result' -and [string]$rec.Status -eq 'Recovered') {
                    $at = ConvertTo-UtcTime $rec.TimestampUtc
                    if (-not $run.ReadingStart) { $run.ReadingStart = $at }
                    $run.ReadingMark = $at
                    $run.Recovered = [int]$run.Recovered + 1
                }
            }
        } catch { }
    }
    # 'Renamed' comes before the 'Recovered' record of its key: EJBCA had the planned name, and the key goes under another one
    $rows = @($tail.Records | Where-Object { $_.RecordType -eq 'Result' -or $_.RecordType -eq 'Renamed' })
    if ($rows.Count -eq 0) { Update-RunEta; return }
    # One key can have several Result records (Recovered -> Completed); count distinct keys and show
    # the latest status per key. The grid rows are OUR objects with the full property set: assigning a
    # property that a journal record lacks (e.g. KeyVerified on a 'Recovered' row) throws on a
    # ConvertFrom-Json object ("The property 'KeyVerified' cannot be found on this object").
    try {
        foreach ($r in $rows) {
            $u = [string]$r.EjbcaUsername
            if ($r.IssuerDn -and $u) { $script:issuerByUsername[$u] = [string]$r.IssuerDn }
            # the username this key really went under (what the reconciliation must look up), by serial number
            if ($r.SerialNumber -and $u) { $script:usernameBySerial[(ConvertTo-WizardSerialKey ([string]$r.SerialNumber))] = $u }
            $renamed = ($r.RecordType -eq 'Renamed')
            # Error or, for an 'AlreadyDelivered' key, the recorded evidence ("import reported the
            # certificate as already present ... verify it belongs to the expected owner")
            $detail = if ($r.Error) { [string]$r.Error } elseif ($r.Evidence) { [string]$r.Evidence } else { $null }
            if (-not $script:seen.ContainsKey($u)) {
                $row = [pscustomobject]@{ EjbcaUsername = $u; PlannedName = $null; Status = [string]$r.Status; KeyVerified = $r.KeyVerified; Error = $detail
                                          IssuedCertificateSerial = $null; IssuedCertificateRevoked = $null; NoCertificateIssued = $false }
                $script:seen[$u] = $row
                [void](C 'GridKeys').Items.Add($row)
            } else {
                $row = $script:seen[$u]
                $row.Status = [string]$r.Status
                $row.KeyVerified = $r.KeyVerified
                $row.Error = $detail
            }
            # Finished is a final record (Completed, Failed, AlreadyDelivered); 'Recovered' is a way-point
            if (([string]$r.Status) -in 'Completed', 'Failed', 'AlreadyDelivered') {
                $script:finished[$u] = $true
                # (for the estimate of the time left only: it must not stop the progress display)
                if ($run) { try { $fin = ConvertTo-UtcTime $r.TimestampUtc; if (-not $run.FirstFinishedAt) { $run.FirstFinishedAt = $fin }; $run.LastFinishedAt = $fin } catch { } }
            }
            if ($renamed -or ($r.PSObject.Properties['RequestedUsername'] -and $r.RequestedUsername -and [string]$r.RequestedUsername -ne $u)) {
                # EJBCA had the name the plan asked for (for another end entity): this key goes under the next free one
                $row.PlannedName = [string]$r.RequestedUsername
                if ($renamed) { $row.Status = "name taken: '$u'" }
            }
            # The 'Recovered' record of a key has no revocation yet: the final one names the certificate
            # EJBCA issued for the recovery and says whether it was revoked again.
            if ($r.PSObject.Properties['IssuedCertificateRevoked'] -and $null -ne $r.IssuedCertificateRevoked) {
                $row.IssuedCertificateRevoked = $r.IssuedCertificateRevoked
                $row.IssuedCertificateSerial = [string]$r.IssuedCertificateSerial
            }
            # Or left valid on request (the revocation was unticked): said for the certificate it names.
            if ($r.PSObject.Properties['IssuedCertificateKept'] -and $r.IssuedCertificateKept) {
                $row.IssuedCertificateRevoked = 'left valid'
                $row.IssuedCertificateSerial = [string]$r.IssuedCertificateSerial
            }
            # Or EJBCA issued none: the end entity's profile reuses the original certificate, which came back with the key.
            if ($r.PSObject.Properties['NoCertificateIssued'] -and $r.NoCertificateIssued) {
                $row.NoCertificateIssued = $true
                $row.IssuedCertificateRevoked = 'none issued'
            }
            [void]$script:logRows.Add($r)
        }
        while ($script:logRows.Count -gt 40) { $script:logRows.RemoveAt(0) }
        $distinct = $script:seen.Count
        $done = $script:finished.Count
        $total = [int]$script:run.Total
        # A run that writes no Import records: the checks begin with the first finished key, and their rate is
        # counted from the end of the reading. (The bulk script writes one Import record per key.)
        if ($run) {
            try {
                if (-not $run.ChecksStart -and $done -gt 0 -and $distinct -ge $total) {
                    $run.ChecksStart = if ($run.ReadingMark) { $run.ReadingMark } else { $run.LastFinishedAt }
                }
            } catch { }
        }
        # The counter and the bar follow the keys that are FINISHED. A run recovers every key from AD CS before it
        # imports anything, so the keys seen would read "N / N", with a full bar, hours before the run ends (seen
        # in the lab on 2026-11-27: 15,000 keys, 4 h 43 min of checks after the import under a full bar). The bar
        # is half for the recovery and half for the checks.
        (C 'RunCounts').Text = "$done / $total"
        if ($total -gt 0) { (C 'RunBar').Value = [Math]::Min(100, 50.0 * [Math]::Min(1.0, $distinct / $total) + 50.0 * [Math]::Min(1.0, $done / $total)) }
        $elapsed = ((Get-Date) - $script:run.Started).TotalSeconds
        if ($done -gt 0 -and $elapsed -gt 0) { (C 'RunRate').Text = '{0:0.00} s/key finished ({1} of {2} recovered)' -f ($elapsed / $done), $distinct, $total }
        elseif ($distinct -ge $total) { (C 'RunRate').Text = "all $total key(s) recovered from AD CS; importing them into EJBCA..." }
        elseif ($distinct -gt 0 -and $elapsed -gt 0) { (C 'RunRate').Text = 'recovering from AD CS: {0} of {1} ({2:0.00} s/key)' -f $distinct, $total, ($elapsed / $distinct) }
        # the estimate of the time left follows the bar: it is made whenever the bar is moved
        Update-RunEta
    } catch { (C 'StatusText').Text = "Progress display warning: $($_.Exception.Message)" }
    (C 'RunLog').Text = (($script:logRows | ForEach-Object { "{0}  {1}  {2}" -f $_.EjbcaUsername, $_.Status, $_.Error }) -join "`r`n")
}

function Get-KeptValidKeys {
    # The keys whose certificate of EJBCA's own was left valid on request (the revocation was unticked).
    # (The text on the left: "$true -eq 'text'" is true in PowerShell for any non-empty text.)
    @($script:seen.Values | Where-Object { 'left valid' -eq [string]$_.IssuedCertificateRevoked })
}

function Write-RunLog([string]$Outcome, [string[]]$Errors, [string[]]$FailedKeys) {
    # What was planned, the child's own progress output and any error, so a run can be diagnosed
    # afterwards (the journal only exists once the child got that far).
    $logPath = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-gui-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff') + '.log')
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('wizard run log ' + (Get-Date -Format 's'))
    $lines.Add("outcome     : $Outcome")
    $lines.Add("plan        : $script:runPlan")
    $lines.Add("journal     : $script:journal")
    $lines.Add("selected    : $($script:runSerials.Count) (run total $($script:run.Total)); keys seen: $($script:seen.Count)")
    $lines.Add("EJBCA certificates revoked: $(@($script:seen.Values | Where-Object { $_.IssuedCertificateRevoked -eq $true }).Count) of $($script:seen.Count) key(s); none issued for $(@($script:seen.Values | Where-Object { $_.NoCertificateIssued }).Count) (the end entity profile reuses the original certificate)")
    $keptKeys = @(Get-KeptValidKeys)
    if ($keptKeys.Count -gt 0) {
        $lines.Add("EJBCA certificates LEFT VALID (the revocation was unticked): $($keptKeys.Count) - they stay valid until revoked; one line each:")
        foreach ($k in $keptKeys) { $lines.Add(("  Revoke-EjbcaIssuedCertificate -Username '{0}' -SerialNumber {1}" -f $k.EjbcaUsername, $k.IssuedCertificateSerial)) }
    }
    if ($FailedKeys.Count -gt 0) {
        # Every failed key with its reason, one line each: with thousands of keys the reason is not among the
        # last 80 lines of the child's output, and a key that could not be recovered is reported here and in the
        # journal only. (The headline keeps the names, the first 20 of them.)
        $lines.Add('failed keys  : ' + ((@($FailedKeys | Select-Object -First 20)) -join ', ') + $(if ($FailedKeys.Count -gt 20) { " ... $($FailedKeys.Count) in all, one line each below" } else { '' }))
        foreach ($u in $FailedKeys) {
            $row = $script:seen[$u]
            $why = if ($row -and $row.Error) { [string]$row.Error }
                   elseif ($row) { "no final record: the run did not get beyond '$($row.Status)' for this key" }
                   else { 'no record in the journal' }
            $lines.Add("  $u : $why")
        }
    }
    $lines.Add('child output (last 80 lines):')
    foreach ($l in @($script:runInfo | Select-Object -Last 80)) { $lines.Add('  ' + $l) }
    if ($Errors.Count -gt 0) {
        $lines.Add('child errors:')
        foreach ($l in $Errors) { $lines.Add('  ' + $l) }
    }
    $script:runLogPath = $logPath
    try { Set-Content -LiteralPath $logPath -Value $lines -Encoding UTF8 } catch { }
    $logPath
}

function Complete-Run {
    $script:runDone = $true
    $out = @()
    $errs = @()
    try { $out = @($script:run.PS.EndInvoke($script:run.Handle)) } catch { $errs += $_.Exception.Message }
    foreach ($e in @($script:run.PS.Streams.Error)) { $errs += $e.ToString() }
    $script:runInfo = @($script:run.PS.Streams.Information | ForEach-Object { $_.ToString() } | Where-Object { $_ })
    $childExit = 0
    if ($out.Count -gt 0 -and $out[-1] -is [int]) { $childExit = [int]$out[-1] }
    $script:run.PS.Dispose()
    # the last records may have been written after the previous tick
    Update-RunProgress
    # A run failed when the child errored, exited non-zero (the script's exit code is 1 when keys
    # failed), or left keys that are neither Completed nor AlreadyDelivered.
    $badKeys = @($script:seen.Values | Where-Object { $_.Status -notin 'Completed', 'AlreadyDelivered' } | ForEach-Object { [string]$_.EjbcaUsername })
    $script:runFailed = ($errs.Count -gt 0) -or ($childExit -ne 0) -or ($badKeys.Count -gt 0)
    $outcome = if ($errs.Count -gt 0) { 'failed (child error)' }
               elseif ($childExit -ne 0 -or $badKeys.Count -gt 0) { "failed ($($badKeys.Count) key(s) failed, child exit code $childExit)" }
               else { 'completed' }
    $logPath = Write-RunLog -Outcome $outcome -Errors $errs -FailedKeys $badKeys
    # What a key's check took in this run: the estimate of the time left of the NEXT run uses it while that run is
    # still reading its keys from AD CS (the checks' rate is not known until they begin). Only a run that ended
    # without failure and checked a fair number of keys says (twenty: the first of every worker's keys end almost
    # together, so a handful says nothing about the pace).
    try {
        if (-not $script:runFailed -and $script:run.ChecksStart -and $script:run.LastFinishedAt -and $script:run.LastFinishedAt -gt $script:run.ChecksStart -and $script:finished.Count -ge 20) {
            $script:priorCheck = @{ Workers = [int]$script:run.Workers; SecondsPerKey = ($script:run.LastFinishedAt - $script:run.ChecksStart).TotalSeconds / $script:finished.Count }
        }
    } catch { }
    if ($script:runFailed) {
        $script:runStatus = if ($errs.Count -gt 0) { "Run failed - see $logPath" }
                            else { "Run finished with $($badKeys.Count) of $($script:run.Total) key(s) failed - see $logPath" }
    } else {
        # what the run did about the certificates EJBCA issues for its recoveries (the run grid shows it per key)
        $revoked = @($script:seen.Values | Where-Object { $_.IssuedCertificateRevoked -eq $true }).Count
        $noneIssued = @($script:seen.Values | Where-Object { $_.NoCertificateIssued }).Count
        $keptValid = @(Get-KeptValidKeys)
        $script:runStatus = if ($keptValid.Count -gt 0) { "Run finished; the $($keptValid.Count) certificate(s) EJBCA issued were LEFT VALID, as asked - the run log names them and how to revoke them" }
                            elseif ($noneIssued -gt 0 -and $revoked -eq 0) { "Run finished; EJBCA issued no certificate - the end entity profile reuses the original one" }
                            elseif ($noneIssued -gt 0) { "Run finished; the $($revoked) certificate(s) EJBCA issued were revoked, $($noneIssued) key(s) got the original certificate back" }
                            elseif ($revoked -gt 0) { "Run finished; the $($revoked) certificate(s) EJBCA issued were revoked" }
                            else { 'Run finished' }
    }
    (C 'RunLog').Text = ("log: {0}`r`n" -f $logPath) + (C 'RunLog').Text
    $keptValid = @(Get-KeptValidKeys)
    if ($keptValid.Count -gt 0) {
        (C 'RunLog').Text = (C 'RunLog').Text + "`r`n" + ('LEFT VALID on EJBCA (the revocation was unticked) - revoke later with Revoke-EjbcaIssuedCertificate: ' +
            ((@($keptValid | ForEach-Object { "$($_.EjbcaUsername) ($($_.IssuedCertificateSerial))" })) -join ', '))
    }
    if ($errs.Count -gt 0) {
        (C 'RunLog').Text = ((@($errs | Select-Object -First 10) -join "`r`n") + "`r`n" + (C 'RunLog').Text)
    }
    # Only a run that ended without failure makes its inputs a "completed set".
    $script:runKeyCompleted = -not $script:runFailed
    [void](Update-RunButtons)
    Start-Reconcile -AfterRun -Serials $script:runSerials | Out-Null
    Show-Step 6
}

function Start-Migration {
    # never start a second child while one is still running: the progress UI tracks a single run and
    # the first runspace would be leaked
    if ($script:run -and $script:run.PS -and -not $script:run.Handle.IsCompleted) {
        (C 'StatusText').Text = 'A run is already in progress - wait for it to finish or press Cancel.'
        return $false
    }
    if ($script:dry) { (C 'StatusText').Text = 'A dry run is in progress - wait for it to finish.'; return $false }
    Stop-Reconcile                      # a new run supersedes any reconciliation in flight
    Build-Summary
    if ($script:selected.Count -eq 0) { (C 'StatusText').Text = 'No certificates selected.'; return $false }
    if (-not (Test-Path -LiteralPath $ScriptPath)) { (C 'StatusText').Text = "Run error: script not found: $ScriptPath"; return $false }
    $sel = (C 'GridClientCert').SelectedItem
    if (-not $sel) { (C 'StatusText').Text = 'Run error: pick a client certificate (step 2).'; return $false }
    # The issuer DN is what addresses the import on EJBCA: without it nothing can be targeted. (It cannot
    # be "picked" from the EJBCA CAs: which CA the operator favours says nothing about which DN the
    # archived certificates were issued under.)
    $issuer = Get-SourceIssuerDn
    if (-not $issuer) { (C 'StatusText').Text = 'Run refused: the source issuer DN is not known - enter the source issuer DN on page 1 first; nothing can be migrated without it'; return $false }
    # What the last config check said about exactly these inputs (refuse early instead of failing
    # after every key was recovered). Without a check the child makes the same check before recovering.
    $v = Get-TargetVerdict
    if ($v -and $v.Verdict -ne 'Found') { (C 'StatusText').Text = "Run refused: $($v.Reason) (step 3)"; return $false }
    # Without the right to revoke every key would fail right after its import (the script refuses such a run
    # before it imports anything): refuse here too, with the reason in sight.
    if (Test-RevokeRefused) { (C 'StatusText').Text = 'Run refused: this certificate may not revoke on EJBCA, so every key would fail at its revocation (step 3, Revoke right)'; return $false }
    if (Test-RecoveryCertificateRefused) { (C 'StatusText').Text = "Run refused: the end entity profile '$(Get-RunEeProfile)' would fail every recovery (step 3, Recovery certificate)"; return $false }
    # Keys are imported over EJBCA's REST certificate API. When it is off the wizard asks for it to be switched on;
    # it does not import over the command line instead (that way leaves keystores and passwords on the EJBCA host).
    if (Test-RestOff) { (C 'StatusText').Text = 'Run refused: EJBCA''s REST certificate API is switched off. Ask an EJBCA administrator to switch it on (step 3: ''Check EJBCA / detect target CA'' says how); nothing is imported over the command line instead.'; return $false }
    if (Test-KeyRecoveryRefused) {
        (C 'StatusText').Text = if ($script:keyRecovery.Result.Enabled -eq $false) { 'Run refused: key recovery is switched off in EJBCA System Configuration (step 3, Key recovery)' }
                                else { 'Run refused: this certificate is not authorized for key recovery on EJBCA (/ra_functionality/keyrecovery) (step 3, Key recovery)' }
        return $false
    }
    if ($script:sweep) { (C 'StatusText').Text = 'A sweep is in progress - wait for it to finish.'; return $false }
    # How many keys are verified in parallel: what the operator typed (a whole number from 1 to 64), refused here
    # instead of by the bulk script after the window changed to the run page
    $workers = Get-RunWorkers
    if ($null -eq $workers) { Build-Summary; (C 'StatusText').Text = "Run refused: 'Keys checked in parallel after the import' must be a whole number from 1 to 64 (summary page); nothing was started."; return $false }

    if ([bool](C 'ChkDryRun').IsChecked) { return (Start-DryRun) }

    # a fresh journal per run: old rows must not pollute the counters
    $script:journal = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-gui-' + [guid]::NewGuid().ToString('N') + '.jsonl')
    $script:journalOffset = 0
    $script:seen = @{}
    $script:finished = @{}
    $script:logRows = New-Object System.Collections.Generic.List[object]
    $script:issuerByUsername = @{}
    $script:runDone = $false
    $script:runFailed = $false
    $script:runLogPath = $null
    (C 'GridKeys').Items.Clear()
    (C 'RunCounts').Text = "0 / $($script:selected.Count)"
    (C 'RunBar').Value = 0
    (C 'RunRate').Text = ''
    (C 'RunEta').Text = ''
    (C 'RunLog').Text = ''
    $planPath = Join-Path ([System.IO.Path]::GetTempPath()) ('pkimig-plan-' + [guid]::NewGuid().ToString('N') + '.csv')
    # The plan is the list of the serial numbers, one a line under the column SearchToken - the file Export-Csv
    # wrote before (every field in double quotes), but written directly: that took more than a second for
    # 30,000 rows with the window waiting.
    $planText = New-Object System.Text.StringBuilder
    [void]$planText.Append('"SearchToken"' + "`r`n")
    foreach ($serial in $script:selected) {
        $s = [string]$serial
        if ($s.Contains('"')) { $s = $s.Replace('"', '""') }
        [void]$planText.Append('"')
        [void]$planText.Append($s)
        [void]$planText.Append('"' + "`r`n")
    }
    [IO.File]::WriteAllText($planPath, $planText.ToString(), (New-Object System.Text.ASCIIEncoding))
    $script:runPlan = $planPath
    # housekeeping: drop stale artifacts from EARLIER runs (plans, journals, logs, recovered keystores);
    # the age filter keeps the current run's files
    $cleaned = 0
    try { $cleaned = (Clear-PkiMigrationTempArtifacts -OlderThanHours 24 -Exclude @($script:journal, $planPath)).RemovedCount } catch { }
    $cleanedNote = if ($cleaned -gt 0) { "; removed $cleaned stale temp artifact(s)" } else { '' }
    (C 'RunMethod').Text = "Plan: $($script:selected.Count) cert(s); journal=$($script:journal)$cleanedNote"
    $script:runSerials = @($script:selected)
    $script:runSerialsVersion++
    $script:runKey = Get-RunKey
    $script:runKeyCompleted = $false
    # single quotes: the child must receive the literal script text, not this scope's variables
    # a hashtable (named splat) is required - an array splats POSITIONALLY and "-Name" strings
    # would be bound as values, not parameter names
    $params = @{
        ModulePath                  = $ModulePath
        PlanPath                    = $planPath
        AdcsCaConfig                = [string](C 'CmbSourceCa').Text
        IssuerDn                    = $issuer
        EjbcaBaseUri                = (C 'TxtBaseUri').Text
        ClientCertificateThumbprint = $sel.Thumbprint
        CertProfile                 = 'ENDUSER'
        EeProfile                   = (Get-RunEeProfile)
        WorkerCount                 = $workers
        JournalPath                 = $script:journal
    }
    if ((C 'TxtCaName').Text.Trim()) { $params['EjbcaCaName'] = (C 'TxtCaName').Text.Trim() }
    # No command-line access goes with the run: the keys are imported over REST, and when EJBCA has that API
    # switched off the run stops and says so (the access of step 3 is for the CA status and the placeholder CA).
    # No password goes with the run, and the wizard takes none: it hands out no keystore, so there is nothing a
    # password of a person could protect. Every keystore the child sends to EJBCA and every end entity gets
    # its own random one-time password there.
    if ((C 'ChkUntrusted').IsChecked) { $params['AllowUntrustedCertificate'] = $true }
    # The revocation unticked: the certificates EJBCA issues for the recoveries stay valid. The child is told,
    # and its journal names every one of them (the run grid and the run log show them).
    if (-not (Test-RevokeOn)) { $params['KeepIssuedCertificate'] = $true }
    # The journal is made here, before the child starts, with what a later session needs when this run does not
    # end (Find-UnfinishedRuns): the plan - the selected certificates -, the source CA and the issuer DN.
    try {
        New-PkiMigrationJournal -Path $script:journal -Metadata @{ Run = 'wizard'; PlanPath = $planPath; SourceCa = [string](C 'CmbSourceCa').Text
                                                                  IssuerDn = $issuer; Selected = $script:selected.Count; KeepIssuedCertificate = (-not (Test-RevokeOn)); Workers = $workers } | Out-Null
    } catch { }
    $ps = [powershell]::Create()
    [void]$ps.AddScript($runScript).AddArgument($ScriptPath).AddArgument($ModulePath).AddArgument($params)
    # ... and the way of the run, for the estimate of the time left (Get-RunEstimate): Workers (for the batches of
    # the checks, and for the rate of the last run to be used again), Recovered, ReadingStart, ReadingMark,
    # ChecksStart, FirstFinishedAt, LastFinishedAt
    $script:run = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Total = $script:selected.Count; Started = (Get-Date)
                                    Workers = [int]$workers; Recovered = 0; ReadingStart = $null; ReadingMark = $null; ChecksStart = $null
                                    FirstFinishedAt = $null; LastFinishedAt = $null }
    Show-Step 5
    # what the status bar said before (a sweep's result, a selection) is not what is happening now
    (C 'StatusText').Text = "Running: $($script:selected.Count) certificate(s) - the keys are recovered from AD CS and imported over REST; the log on this page follows the run."
    $timer.Start()
    return $true
}

function Start-DryRun {
    # A real dry run: the same checks a run depends on, read-only, in the background.
    $sel = (C 'GridClientCert').SelectedItem
    $params = @{
        ModulePath   = $ModulePath
        Thumbprint   = [string]$sel.Thumbprint
        BaseUri      = (C 'TxtBaseUri').Text
        AdsCaConfig  = [string](C 'CmbSourceCa').Text
        Serials      = @($script:selected)
        IssuerDn     = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
        EeProfile    = (Get-RunEeProfile)
        # the revocation as it is ticked: the dry run does not ask for the right to revoke when it is off
        KeepIssuedCertificate = (-not (Test-RevokeOn))
        AllowUntrusted = [bool](C 'ChkUntrusted').IsChecked
    }
    # The pre-flight always needs EJBCA's REST certificate API (keys are imported over it); it does not look at
    # any command line. The check of the CA status over the command line is made by Check-Config (step 3).
    $script:dryReport = @()
    $script:dryRevokeOn = Test-RevokeOn
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript($dryScript).AddArgument($params)
        $script:dryKey = Get-RunKey
        $script:dry = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Total = $script:selected.Count }
    } catch {
        $script:dry = $null
        (C 'StatusText').Text = "Dry run could not start: $($_.Exception.Message)"
        return $false
    }
    (C 'StatusText').Text = "Dry run: checking EJBCA, the target CA and $($script:selected.Count) source certificate(s) - nothing is imported..."
    Build-Summary
    $timer.Start()
    return $true
}

function Complete-DryRun {
    $dry = $script:dry
    $script:dry = $null
    $r = $null
    $errs = @()
    try { $o = @($dry.PS.EndInvoke($dry.Handle)); if ($o.Count -gt 0) { $r = $o[-1] } } catch { $errs += $_.Exception.Message }
    $errs += @($dry.PS.Streams.Error | ForEach-Object { $_.ToString() })
    $dry.PS.Dispose()
    $lines = @('', '--- dry run (nothing was imported or changed) ---')
    $failed = @()
    if ($r -and $r.Checks) {
        foreach ($c in @($r.Checks)) {
            $lines += ("{0,-20}: {1} {2}" -f $c.Name, $(if ($c.Ok) { 'OK    ' } else { 'FAILED' }), $c.Detail)
            if (-not $c.Ok) { $failed += $c.Name }
        }
    } else {
        $lines += ('the dry run itself failed: ' + (($errs -join '; ') -replace '\s+', ' '))
        $failed += 'dry run'
    }
    $lines += $(if ($r -and $r.Ok) { 'Result: PASSED' } else { 'Result: FAILED - a run would stop at the first failed check above.' })
    $script:dryReport = $lines
    if ($script:step -eq 4) { Build-Summary; Set-SummaryStatus }
    (C 'StatusText').Text = if ($r -and $r.Ok) { "Dry run passed ($(@($r.Checks).Count) checks) - nothing was imported." }
                            else { 'Dry run FAILED: ' + ($failed -join ', ') }
    [void](Update-RunButtons)
}

function Stop-Reconcile {
    $q = $script:recon
    if (-not $q) { return }
    if ($q.PS) {
        try { $q.PS.Stop() } catch { }
        try { $null = @($q.PS.EndInvoke($q.Handle)) } catch { }
        $q.PS.Dispose()
    }
    $script:recon = $null
}

function Start-Reconcile([switch]$AfterRun, [string[]]$Serials) {
    # Read-only reconciliation in the background, in chunks so the window stays responsive and the
    # progress is visible. A finished run reconciles the selection it was STARTED with; the button
    # reconciles the current selection.
    Stop-Reconcile
    $list = Get-UniqueValues $Serials
    if ($list.Count -eq 0) { (C 'StatusText').Text = 'Nothing to reconcile: no certificates selected.'; return $false }
    $sel = (C 'GridClientCert').SelectedItem
    if (-not $sel) { (C 'StatusText').Text = 'Pick a client certificate first (step 2).'; return $false }
    $issuerBox = ((C 'TxtIssuerDn').Text -replace ',\s+', ',').Trim()
    $entries = @($list | ForEach-Object {
        # The username the run really used for this certificate (another one when EJBCA had the planned
        # name: $script:usernameBySerial, from the journal); without a run, the planned one.
        $u = $script:usernameBySerial[(ConvertTo-WizardSerialKey ([string]$_))]
        if (-not $u) { $u = 'mig-' + (($_ -replace '[^A-Za-z0-9]', '-').ToLowerInvariant()) }
        # With an empty issuer box the issuer DN the run recorded for the key is used (by-serial lookup).
        $issuer = $issuerBox
        if (-not $issuer -and $script:issuerByUsername.ContainsKey($u)) { $issuer = $script:issuerByUsername[$u] }
        [pscustomobject]@{ EjbcaUsername = $u; SerialNumber = $_; IssuerDn = $issuer }
    })
    (C 'GridState').Items.Clear()
    (C 'ResultSummary').Text = "Reconciling 0 / $($entries.Count)..."
    $script:recon = [pscustomobject]@{
        Entries = $entries; Next = 0; InFlight = 0; PS = $null; Handle = $null
        Thumbprint = [string]$sel.Thumbprint; BaseUri = (C 'TxtBaseUri').Text
        AllowUntrusted = [bool](C 'ChkUntrusted').IsChecked; Chunk = 20
        AfterRun = [bool]$AfterRun; Errors = New-Object System.Collections.Generic.List[string]
    }
    $script:resultsReady = $true
    (C 'BtnResults').Visibility = if ($script:step -ne 6) { 'Visible' } else { 'Collapsed' }     # reachable from now on
    (C 'StatusText').Text = 'Reconciling...'
    $timer.Start()
    return $true
}

function Update-Reconcile {
    # One step of the reconciliation: collect the chunk that finished, start the next one. Returns
    # $true while there is something left to do (the timer keeps ticking).
    $q = $script:recon
    if (-not $q) { return $false }
    if ($q.PS) {
        if (-not $q.Handle.IsCompleted) { return $true }
        $from = $q.Next
        $count = $q.InFlight
        $rows = @()
        $errs = @()
        try { $rows = @($q.PS.EndInvoke($q.Handle)) } catch { $errs += $_.Exception.Message }
        $errs += @($q.PS.Streams.Error | ForEach-Object { $_.ToString() })
        foreach ($x in $rows) {
            if ($x) { foreach ($one in @($x)) { if ($one) { [void](C 'GridState').Items.Add($one) } } }
        }
        if ($errs.Count -gt 0) {
            # The chunk failed as a whole: one Unknown row per entry, so that no key silently drops out.
            foreach ($en in @($q.Entries[$from..($from + $count - 1)])) {
                [void](C 'GridState').Items.Add([pscustomobject]@{
                    EjbcaUsername = $en.EjbcaUsername; SerialNumber = $en.SerialNumber; IssuerDn = $en.IssuerDn
                    Verdict = 'Unknown'; Reason = 'reconciliation error: ' + ($errs -join '; ')
                })
            }
            foreach ($er in $errs) { $q.Errors.Add($er) }
        }
        $q.Next = $from + $count
        $q.Handle = $null
    }
    if ($q.Next -lt $q.Entries.Count) {
        $to = [Math]::Min($q.Next + $q.Chunk, $q.Entries.Count) - 1
        $chunk = @($q.Entries[$q.Next..$to])
        $params = @{ ModulePath = $ModulePath; Thumbprint = $q.Thumbprint; BaseUri = $q.BaseUri; Entries = $chunk; AllowUntrusted = $q.AllowUntrusted }
        # The runspace of the previous chunk is reused (the module stays imported in it).
        if ($q.PS) {
            try { $q.PS.Streams.ClearStreams(); $q.PS.Commands.Clear() } catch { $q.PS.Dispose(); $q.PS = $null }
        }
        $started = $false
        for ($attempt = 0; $attempt -lt 2 -and -not $started; $attempt++) {
            if (-not $q.PS) { $q.PS = [powershell]::Create() }
            try {
                [void]$q.PS.AddScript($reconScript).AddArgument($params)
                $q.Handle = $q.PS.BeginInvoke()
                $started = $true
            } catch {
                $errs = @($_.Exception.Message)
                $q.PS.Dispose(); $q.PS = $null; $q.Handle = $null
            }
        }
        if (-not $started) {
            foreach ($en in $chunk) {
                [void](C 'GridState').Items.Add([pscustomobject]@{
                    EjbcaUsername = $en.EjbcaUsername; SerialNumber = $en.SerialNumber; IssuerDn = $en.IssuerDn
                    Verdict = 'Unknown'; Reason = 'reconciliation could not start: ' + ($errs -join '; ')
                })
            }
            foreach ($er in $errs) { $q.Errors.Add($er) }
            $q.Next += $chunk.Count
            return ($q.Next -lt $q.Entries.Count)
        }
        $q.InFlight = $chunk.Count
        (C 'ResultSummary').Text = "Reconciling $([Math]::Min($q.Next, $q.Entries.Count)) / $($q.Entries.Count)..."
        return $true
    }
    if ($q.PS) { $q.PS.Dispose() }
    $script:recon = $null
    Show-ReconcileSummary $q
    return $false
}

function Show-ReconcileSummary($q) {
    # Every verdict is accounted for: a key that is "present but different" or "unknown" is not migrated.
    $state = @((C 'GridState').Items)
    $mig = @($state | Where-Object { $_.Verdict -eq 'Migrated' }).Count
    $bySerial = @($state | Where-Object { $_.Verdict -eq 'Migrated' -and $_.MatchedBy -eq 'CaSerial' }).Count
    $notMig = @($state | Where-Object { $_.Verdict -eq 'NotMigrated' }).Count
    $different = @($state | Where-Object { $_.Verdict -eq 'PresentButDifferent' }).Count
    $unknown = @($state | Where-Object { $_.Verdict -eq 'Unknown' }).Count
    $text = "Reconciliation: $mig / $($state.Count) Migrated"
    if ($bySerial -gt 0) { $text += " ($bySerial already migrated earlier - found by serial in EJBCA, not attached to the selected end entity)" }
    $text += "; not migrated: $notMig"
    if ($different -gt 0) { $text += "; present but different: $different" }
    if ($unknown -gt 0) { $text += "; unknown: $unknown" }
    (C 'ResultSummary').Text = $text
    # After a run the status bar keeps saying how the run went; the reconciliation is in the line above.
    (C 'StatusText').Text = if ($q.AfterRun) { $script:runStatus } else { 'Reconciliation done' }
    if ($script:runLogPath) {
        try {
            Add-Content -LiteralPath $script:runLogPath -Value ("reconcile  : " + $text) -Encoding UTF8
            foreach ($er in $q.Errors) { Add-Content -LiteralPath $script:runLogPath -Value ("  reconciliation error: " + $er) -Encoding UTF8 }
        } catch { }
    }
}

function Update-Run {
    # The timer tick: drive whatever is in flight (dry run, placeholder CA, child, reconciliation) and
    # stop when idle.
    $busy = $false
    if ($script:caCreate) {
        if ($script:caCreate.Handle.IsCompleted) { Complete-PlaceholderCa } else { $busy = $true }
    }
    if ($script:dry) {
        if ($script:dry.Handle.IsCompleted) { Complete-DryRun } else { $busy = $true }
    }
    if ($script:run -and -not $script:runDone) {
        Update-RunProgress
        if ($script:run.Handle.IsCompleted) { Complete-Run } else { $busy = $true }
    }
    if (Update-Sweep) { $busy = $true }
    if (Update-Reconcile) { $busy = $true }
    if (-not $busy) { $timer.Stop() }
}
function Wait-Sweep {
    # headless modes have no timer: pump the sweep until it is finished
    $deadline = (Get-Date).AddHours(2)
    while ((Update-Sweep) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 150 }
}
function Wait-Reconcile {
    # headless modes have no timer: pump the reconciliation until it is finished
    $deadline = (Get-Date).AddHours(2)
    while ((Update-Reconcile) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 150 }
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(1000)
# a dispatcher callback must never throw: an unhandled exception here kills the whole window
$timer.Add_Tick({ try { Update-Run } catch { (C 'StatusText').Text = "Progress update error: $($_.Exception.Message)" } })

# --- wiring ------------------------------------------------------------------------
(C 'BtnDiscoverCa').Add_Click({ try { Load-SourceCas } catch { (C 'StatusText').Text = "CA discovery failed: $($_.Exception.Message)" } })
(C 'BtnLoadKra').Add_Click({ try { Load-Kra } catch { (C 'StatusText').Text = "KRA load failed: $($_.Exception.Message)" } })
# A pick from the list: the selected item is passed, because the box's editable text is updated only after
# this event (Update-CaInfo). A configuration that was typed is settled when the box loses the focus.
# (Handlers of the window's events never throw: an unhandled exception there ends the window.)
(C 'CmbSourceCa').Add_SelectionChanged({
    try {
        $picked = [string](C 'CmbSourceCa').SelectedItem
        if ($picked) { Update-CaInfo -Config $picked }
    } catch { try { (C 'StatusText').Text = "The source issuer DN could not be settled for the source CA: $($_.Exception.Message)" } catch { } }
})
(C 'CmbSourceCa').Add_LostFocus({
    try { Update-CaInfo }
    catch { try { (C 'StatusText').Text = "The source issuer DN could not be settled for the source CA: $($_.Exception.Message)" } catch { } }
})
(C 'TxtIssuerDn').Add_TextChanged({
    if ($script:settingIssuerDn) { return }
    $script:issuerDnSource = 'typed'
    $script:issuerDnCa = [string](C 'CmbSourceCa').Text          # typed for the CA in the box now
    Sync-TargetCaToIssuer
})

(C 'BtnLoadClientCerts').Add_Click({ try { Load-ClientCerts } catch { (C 'StatusText').Text = $_.Exception.Message } })
(C 'TxtCertFilter').Add_TextChanged({ try { Load-ClientCerts } catch { } })

(C 'BtnCheckConfig').Add_Click({ try { Check-Config } catch { (C 'TxtConfigInfo').Text = "ERROR: $($_.Exception.Message)"; (C 'StatusText').Text = 'Config check failed' } })
(C 'BtnCreatePlaceholderCa').Add_Click({ try { Start-PlaceholderCa | Out-Null } catch { (C 'StatusText').Text = "Could not create the placeholder CA: $($_.Exception.Message)" } })
(C 'BtnCopyPlaceholderCaCommand').Add_Click({ try { Copy-PlaceholderCaCommand } catch { (C 'StatusText').Text = $_.Exception.Message } })
(C 'BtnCopyPlaceholderProperties').Add_Click({ try { Copy-PlaceholderProperties } catch { (C 'StatusText').Text = $_.Exception.Message } })
# Who creates the placeholder CA, and the choices its property list is made from
foreach ($r in 'RbPlaceholderFromWizard', 'RbPlaceholderInEjbca') { (C $r).Add_Checked({ try { Update-PlaceholderMode } catch { } }) }
# Another end entity profile: what the last check said about the recovery no longer applies
(C 'TxtEeProfile').Add_TextChanged({ try { $script:recoveryCertificate = $null } catch { } })
# Another number of parallel checks: the summary says what the box holds (and refuses it when it is not a number)
(C 'TxtWorkers').Add_TextChanged({ try { if ($script:step -eq 4) { Build-Summary } } catch { } })
(C 'ChkRevoke').Add_Click({
    try {
        # Only the operator's own click lands here; a preset (or the code) sets the tick without one.
        if (-not (Test-RevokeOn) -and -not (Confirm-KeepIssuedCertificates)) {
            (C 'ChkRevoke').IsChecked = $true
            (C 'StatusText').Text = 'The revocation stays on: nothing of EJBCA''s own stays valid after a run.'
        } else {
            Update-RevokeRightLine
            # what step 3 announced about the right to revoke holds for the revocation it saw ticked
            if ((C 'StatusText').Text -eq 'Config check: this certificate may NOT revoke on EJBCA - a run would fail at every key (step 3, Revoke right)') {
                (C 'StatusText').Text = 'Config check OK'
            }
        }
        if ($script:step -eq 4) { Build-Summary; Set-SummaryStatus }
    } catch { }
})
# Step 3's upper part may take the page but the share of the info box; more than that scrolls (Update-Step3Layout).
$window.Add_SizeChanged({ Update-Step3Layout })
foreach ($c in 'TxtPlaceholderCaName', 'TxtPlaceholderYears') { (C $c).Add_TextChanged({ try { if (-not (Test-PlaceholderFromWizard)) { Update-PlaceholderProperties } } catch { } }) }
(C 'CmbPlaceholderKeySize').Add_SelectionChanged({ try { if (-not (Test-PlaceholderFromWizard)) { Update-PlaceholderProperties } } catch { } })
(C 'CmbTargetCa').Add_SelectionChanged({
    # The box reports, it does not decide. The source issuer DN (page 1) is the address of the import and
    # of the recovery, and it is never written from here: it used to be, so a pick - or a preset, on the
    # first check of a wizard start - replaced it without a word, and the run then aimed at another CA.
    if ($script:settingTargetBox) { return }
    $i = (C 'CmbTargetCa').SelectedItem
    if ($i -and -not $i.Eligible) {
        # Only a CA that can take these certificates can be picked (the list greys the others out; this is
        # what a pick by keyboard, automation or code comes to). It is undone at once, and it says why.
        $script:settingTargetBox = $true
        try { (C 'CmbTargetCa').SelectedItem = $script:eligibleTarget } finally { $script:settingTargetBox = $false }
        (C 'TxtCaName').Text = [string]$script:eligibleTarget.Name
        (C 'StatusText').Text = "'$($i.Name)' cannot be the target: $($i.Reason). The target CA is the EJBCA CA that has the source issuer DN."
        return
    }
    $script:eligibleTarget = $i
    (C 'TxtCaName').Text = [string]$i.Name
})

(C 'BtnLoadCerts').Add_Click({ try { Load-Certs } catch { (C 'TxtCertInfo').Text = "ERROR: $($_.Exception.Message)" } })
(C 'BtnSelectAll').Add_Click({ try { $null = (Select-AllCertificates) } catch { (C 'StatusText').Text = "Selecting the certificates failed: $($_.Exception.Message)" } })
(C 'BtnClearSelection').Add_Click({ try { Clear-CertificateSelection } catch { (C 'StatusText').Text = "Clearing the selection failed: $($_.Exception.Message)" } })
# --- page 4's list: the selection is the wizard's (Set-RowPicked ...); the grid only shows it --------------------
# The grid's own selection follows the operator's clicks; what it holds is picked, what it drops is not.
(C 'GridCerts').Add_SelectionChanged({ param($sender, $e)
    try { Set-CertSelectionFromGrid $e.AddedItems $e.RemovedItems }
    catch { try { (C 'StatusText').Text = "The selection could not be followed: $($_.Exception.Message)" } catch { } }
})
# a row made on screen shows whether it is picked; a row that leaves the screen is forgotten
(C 'GridCerts').Add_LoadingRow({ param($sender, $e) try { $null = $script:realizedCertRows.Add($e.Row); Paint-CertRow $e.Row } catch { } })
(C 'GridCerts').Add_UnloadingRow({ param($sender, $e) try { $script:realizedCertRows.Remove($e.Row) } catch { } })
# A click on a row, before the grid acts on it. (Handlers of the window's events never throw: an unhandled
# exception there ends the window.)
(C 'GridCerts').Add_PreviewMouseLeftButtonDown({ param($sender, $e)
    try {
        $row = Find-CertGridRow $e.OriginalSource
        if (-not $row -or -not $row.Item) { return }
        $mod = [System.Windows.Input.Keyboard]::Modifiers
        if (Invoke-CertGridClick $row.Item ([bool]($mod -band [System.Windows.Input.ModifierKeys]::Control)) ([bool]($mod -band [System.Windows.Input.ModifierKeys]::Shift))) { $e.Handled = $true }
    } catch { try { (C 'StatusText').Text = "The click on the list could not be followed: $($_.Exception.Message)" } catch { } }
})
(C 'GridCerts').Add_PreviewKeyDown({ param($sender, $e)
    try {
        $mod = [System.Windows.Input.Keyboard]::Modifiers
        if (Invoke-CertGridKey ([string]$e.Key) ([bool]($mod -band [System.Windows.Input.ModifierKeys]::Control)) ([bool]($mod -band [System.Windows.Input.ModifierKeys]::Shift))) { $e.Handled = $true }
    } catch { try { (C 'StatusText').Text = "The key could not be followed: $($_.Exception.Message)" } catch { } }
})

(C 'BtnNext').Add_Click({
    # Certificates picked in the list are the selection again: a takeover of a run that did not end ends here
    if ($script:step -eq 3 -and $script:takeover -and (Get-PickedCount) -gt 0) { $script:takeover = $null; $script:sweepReport = @(); Touch-Picked }
    if ($script:step -eq 3) { Build-Summary }
    if ($script:step -eq 4) { return }
    Go-ToStep ($script:step + 1)
})
(C 'BtnBack').Add_Click({
    # from the results page go back to the summary, not to the transient run page
    $target = if ($script:step -eq 6) { 4 } else { $script:step - 1 }
    Go-ToStep $target
})
(C 'BtnResults').Add_Click({ Go-ToStep 6 })
# the step chips are a navigation aid as well (guarded by Go-ToStep)
for ($k = 1; $k -le $steps.Count; $k++) {
    $chip = C ('Chip' + $k)
    $chip.Cursor = 'Hand'
    $chip.Add_MouseLeftButtonUp({
        param($sender, $e)
        $n = [int]([string]$sender.Name -replace '[^0-9]', '')
        if ($n -ge 1) { Go-ToStep ($n - 1) }
    })
}

(C 'BtnVerify').Add_Click({ try { Start-Reconcile | Out-Null } catch { (C 'StatusText').Text = "Reconcile error: $($_.Exception.Message)" } })
(C 'BtnExport').Add_Click({
    $dlg = New-Object Microsoft.Win32.SaveFileDialog
    $dlg.Filter = 'JSON (*.json)|*.json'
    if ($dlg.ShowDialog() -eq $true) { (C 'GridState').Items | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $dlg.FileName -Encoding UTF8 }
})

$startRun = { try { Start-Migration | Out-Null } catch { (C 'StatusText').Text = "Run error: $($_.Exception.Message)" } }
(C 'BtnRun').Add_Click($startRun)
# explicit override for a set that already completed (Start-Migration resets the marker / re-plans)
(C 'BtnRerun').Add_Click($startRun)
(C 'BtnSweep').Add_Click({ try { Start-Sweep $false | Out-Null } catch { (C 'StatusText').Text = "Sweep error: $($_.Exception.Message)" } })
(C 'BtnUnfinishedRun').Add_Click({ try { Use-UnfinishedRun | Out-Null } catch { (C 'StatusText').Text = "Could not take over the certificates: $($_.Exception.Message)" } })
(C 'BtnCancel').Add_Click({
    if (-not $script:run) { return }
    try { $script:run.PS.Stop() } catch { }
    # collect whatever the child produced, then release it: a cancelled run is over, not "in progress"
    try { $null = @($script:run.PS.EndInvoke($script:run.Handle)) } catch { }
    Update-RunProgress
    # how long the run went until it was cancelled (the estimate of the time left is over then)
    try { (C 'RunEta').Text = 'Cancelled after ' + (Format-RunDuration ((Get-Date) - $script:run.Started)) } catch { }
    $errs = @($script:run.PS.Streams.Error | ForEach-Object { $_.ToString() })
    $script:runInfo = @($script:run.PS.Streams.Information | ForEach-Object { $_.ToString() } | Where-Object { $_ })
    $script:run.PS.Dispose()
    $logPath = Write-RunLog -Outcome 'cancelled by the user' -Errors $errs -FailedKeys @()
    $script:run = $null
    $script:runDone = $false
    $script:runKeyCompleted = $false
    (C 'StatusText').Text = "Cancelled - log: $logPath"
    [void](Update-RunButtons)
    Show-Step 4
    # keep ticking only if a reconciliation is still in flight
    if (-not (Update-Reconcile)) { $timer.Stop() }
})

# --- initial load -------------------------------------------------------------------
try { Load-SourceCas } catch { }
try { Load-Kra } catch { }
try { Load-ClientCerts } catch { }
# runs of earlier sessions that did not end (offered on the summary page)
try { $script:unfinishedRuns = Find-UnfinishedRuns } catch { $script:unfinishedRuns = @() }
Show-Step 0

if ($ReconcileOnly) {
    # headless: load the certificate list and run only the read-only reconciliation (results page)
    try {
        Load-Templates
        Load-Certs
        if ((C 'GridCerts').Items.Count -eq 0) { Write-Output 'RECONCILE no certificates loaded'; exit 5 }
        $n = if ($AutoRunCount -gt 0) { [Math]::Min($AutoRunCount, (C 'GridCerts').Items.Count) } else { (C 'GridCerts').Items.Count }
        if ($n -eq (C 'GridCerts').Items.Count) { $null = (Select-AllCertificates) }
        else { for ($i = 0; $i -lt $n; $i++) { Set-RowPicked ((C 'GridCerts').Items[(C 'GridCerts').Items.Count - 1 - $i]) $true } }
        Build-Summary
        [void](Start-Reconcile -Serials $script:selected)
        Wait-Reconcile
        Write-Output ("RECONCILE summary: " + (C 'ResultSummary').Text)
        # serials are masked: the classes below say why messages differ, without listing lab serials
        foreach ($s in @((C 'GridState').Items | Where-Object { $_.MatchedBy -eq 'CaSerial' } | Select-Object -First 3)) {
            $masked = ([string]$s.Reason -replace '\b[0-9A-Fa-f]{20,}\b', '<serial>')
            Write-Output ("RECONCILE by-serial: {0} | {1} | {2}" -f ([string]$s.EjbcaUsername -replace '[0-9A-Fa-f]{16,}', '<serial>'), $s.Verdict, $masked)
        }
        # distinct message classes - why per-key messages differ
        $groups = @{}
        foreach ($s in @((C 'GridState').Items)) {
            $norm = ([string]$s.Reason -replace '\b[0-9A-Fa-f]{20,}\b', '<serial>')
            $k = "{0} | matchedBy={1} | {2}" -f $s.Verdict, $(if ($s.MatchedBy) { $s.MatchedBy } else { '-' }), $norm
            if ($groups.ContainsKey($k)) { $groups[$k]++ } else { $groups[$k] = 1 }
        }
        foreach ($k in @($groups.Keys | Sort-Object { -$groups[$_] })) { Write-Output ("RECONCILE class: {0} x  {1}" -f $groups[$k], $k) }
    } catch { Write-Output ("RECONCILE ERROR: " + $_.Exception.Message) }
    exit 0
}

if ($AutoRun) {
    # headless exercise of the exact run path (no window); used to test the Run button logic on a host
    try {
        Load-Templates
        Load-Certs
        if ((C 'GridCerts').Items.Count -eq 0) { Write-Output 'AUTORUN no certificates loaded'; exit 5 }
        # -AutoRunCount <n>: select the first n rows (n<=0 selects the newest row only, -1 selects all)
        $n = if ($AutoRunCount -lt 0) { (C 'GridCerts').Items.Count } elseif ($AutoRunCount -gt 0) { [Math]::Min($AutoRunCount, (C 'GridCerts').Items.Count) } else { 1 }
        if ($n -eq (C 'GridCerts').Items.Count) { $null = (Select-AllCertificates) }
        else {
            # newest first: a small sample should be the freshly enrolled certificates
            for ($i = 0; $i -lt $n; $i++) { Set-RowPicked ((C 'GridCerts').Items[(C 'GridCerts').Items.Count - 1 - $i]) $true }
        }
        $serial = (C 'GridCerts').Items[(C 'GridCerts').Items.Count - 1].SerialNumber
        $ok = Start-Migration
        Write-Output ("AUTORUN started={0} selected={1} rows={2} firstSerial={3}" -f $ok, $script:selected.Count, $n, $serial)
        if ($ok) {
            # regression check for the in-flight guard: a second start must be refused
            $second = Start-Migration
            Write-Output ("AUTORUN second-start={0} (must be False while a run is in progress)" -f $second)
            $deadline = (Get-Date).AddMinutes(45)
            while (-not $script:runDone -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 1000
                try { Update-Run } catch { Write-Output ("AUTORUN update error: " + $_.Exception.Message) }
            }
            Wait-Reconcile
            Write-Output ("AUTORUN done={0} counts={1} status={2}" -f $script:runDone, (C 'RunCounts').Text, (C 'StatusText').Text)
            Write-Output ("AUTORUN outcome: failed={0} run-status='{1}' logfile={2}" -f $script:runFailed, $script:runStatus, $script:runLogPath)
            foreach ($l in @($script:runInfo | Select-Object -First 15)) { Write-Output ("AUTORUN info-head: {0}" -f $l) }
            foreach ($l in @($script:runInfo | Select-Object -Last 15)) { Write-Output ("AUTORUN info-tail: {0}" -f $l) }
            $gridRows = (C 'GridKeys').Items
            Write-Output ("AUTORUN grid={0} rows" -f @($gridRows).Count)
            foreach ($g in @($gridRows | Select-Object -First 5)) {
                Write-Output ("AUTORUN grid-row: {0} | {1} | verified={2} | err={3}" -f $g.EjbcaUsername, $g.Status, $g.KeyVerified, $g.Error)
            }
            # navigation regression: a completed run must stay reachable after going back
            $stateRows = @((C 'GridState').Items).Count
            $click = { New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent) }
            Show-Step 4
            $resultsBtn = (C 'BtnResults').Visibility.ToString()
            (C 'BtnResults').RaiseEvent((& $click))
            $toResults = $script:step
            (C 'BtnBack').RaiseEvent((& $click))
            $afterBack = $script:step
            $stateRows2 = @((C 'GridState').Items).Count
            Write-Output ("AUTORUN nav: stateRows={0} resultsButtonOnSummary={1} resultsStep={2} backStep={3} stateRowsAfterBack={4}" -f `
                    $stateRows, $resultsBtn, $toResults, $afterBack, $stateRows2)
            $chipStep = $null
            try {
                $mbe = New-Object System.Windows.Input.MouseButtonEventArgs([System.Windows.Input.Mouse]::PrimaryDevice, 0, ([System.Windows.Input.MouseButton]::Left))
                $mbe.RoutedEvent = [System.Windows.UIElement]::MouseLeftButtonUpEvent
                (C 'Chip4').RaiseEvent($mbe)
                $chipStep = $script:step
            } catch { $chipStep = "error: $($_.Exception.Message)" }
            Write-Output ("AUTORUN nav-chip: Chip4 -> step={0} (expect 3)" -f $chipStep)
            # Run is disabled for a completed set, re-enabled when the selection changes. A FAILED run
            # must leave Run enabled instead.
            $allRows = (C 'GridCerts').Items
            $lastRow = $allRows[$allRows.Count - 1]
            Show-Step 4
            $runEnabled1 = (C 'BtnRun').IsEnabled
            $rerun1 = (C 'BtnRerun').Visibility.ToString()
            Show-Step 0
            $rerunElsewhere = (C 'BtnRerun').Visibility.ToString()
            Set-RowPicked $lastRow $false
            Build-Summary
            $runEnabled2 = (C 'BtnRun').IsEnabled
            Set-RowPicked $lastRow $true
            Build-Summary
            $runEnabled3 = (C 'BtnRun').IsEnabled
            $rerun2 = (C 'BtnRerun').Visibility.ToString()
            Show-Step 4
            $rerunStarted = $false
            if ($AutoRunRerun) {
                # the override goes through the same Start-Migration path and really migrates again
                (C 'BtnRerun').RaiseEvent((& $click))
                $rerunStarted = ($null -ne $script:run -and -not $script:runDone)
                if ($rerunStarted) {
                    $deadline2 = (Get-Date).AddMinutes(20)
                    while (-not $script:runDone -and (Get-Date) -lt $deadline2) {
                        Start-Sleep -Milliseconds 1000
                        try { Update-Run } catch { }
                    }
                    Wait-Reconcile
                    Write-Output ("AUTORUN rerun-done: done={0} counts={1} status={2}" -f $script:runDone, (C 'RunCounts').Text, (C 'StatusText').Text)
                }
            }
            Write-Output ("AUTORUN buttons: completedSetDisablesRun={0} rerunOnSummary={1} rerunElsewhere={2} runEnabledAfterDeselect={3} runDisabledAgainAfterReselect={4} rerunVisible2={5} rerunStarted={6}" -f `
                    (-not $runEnabled1), $rerun1, $rerunElsewhere, $runEnabled2, (-not $runEnabled3), $rerun2, $rerunStarted)
            foreach ($l in @((C 'RunLog').Text -split "`r`n" | Where-Object { $_ } | Select-Object -First 12)) { Write-Output ("AUTORUN log: {0}" -f $l) }
            Write-Output ("AUTORUN result: {0}" -f (C 'ResultSummary').Text)
        }
    } catch { Write-Output ("AUTORUN ERROR: " + $_.Exception.Message) }
    exit 0
}

if ($Preview) {
    # render every step to a PNG (offscreen, no window shown) so the layout can be reviewed
    function Save-Preview([string]$name) {
        Update-Step3Layout
        $content = $window.Content
        $w = [double]$window.Width
        $h = [double]$window.Height
        $size = New-Object System.Windows.Size($w, $h)
        # two passes: the DataGrid header presenter only recomputes star column widths on a
        # later layout round, so a single pass renders the star column header far too narrow
        foreach ($pass in 1..2) {
            $content.Measure($size)
            $content.Arrange((New-Object System.Windows.Rect(0, 0, $w, $h)))
            $content.UpdateLayout()
        }
        $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap([int]$w, [int]$h, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32))
        $rtb.Render($content)
        $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $p = Join-Path $Preview ($name + '.png')
        $fs = [System.IO.File]::Create($p)
        $enc.Save($fs)
        $fs.Dispose()
        Write-Output ("PREVIEW {0}" -f $p)
    }
    try {
        if (-not (Test-Path -LiteralPath $Preview)) { New-Item -ItemType Directory -Force -Path $Preview | Out-Null }
        try { Load-SourceCas } catch { }
        try { Load-Kra } catch { }
        try { Load-ClientCerts } catch { }
        Show-Step 0; Save-Preview 'step1-source'
        Show-Step 1; Save-Preview 'step2-target'
        try { Check-Config } catch { }
        Show-Step 2; Save-Preview 'step3-config'
        # step 3 with the placeholder panel, in both of its ways: a source CA that no EJBCA CA stands in for
        try {
            $script:caList = @{ Key = (Get-TargetKey); List = @([pscustomobject]@{ Name = 'ManagementCA'; SubjectDn = 'CN=ManagementCA,O=lab'; IssuerDn = 'CN=ManagementCA,O=lab' }) }
            (C 'TxtIssuerDn').Text = 'CN=Issuing-CA-1,DC=pki-mig,DC=test'
            (C 'TxtCliHost').Text = 'ejbca.lab'; (C 'TxtCliUser').Text = 'lab'; (C 'TxtCliKeyFile').Text = 'C:\keys\id_ed25519'
            Update-PlaceholderCaPanel
            (C 'RbPlaceholderFromWizard').IsChecked = $true
            Update-PlaceholderCaPanel
            Save-Preview 'step3-placeholder-from-wizard'
            (C 'RbPlaceholderInEjbca').IsChecked = $true
            Save-Preview 'step3-placeholder-in-ejbca'
            Write-Output ("PREVIEW step 3: page {0} px high, its upper part at most {1} px, the info box {2} px" -f (C 'Step3').Parent.ActualHeight, (C 'Step3Top').MaxHeight, (C 'TxtConfigInfo').ActualHeight)
        } catch { Write-Output ("PREVIEW ERROR (placeholder panel): " + $_.Exception.Message) }
        Show-Step 3; Save-Preview 'step4-certificates'
        Show-Step 4; Save-Preview 'step5-summary'
        # run page: sample progress so the layout can be judged without migrating
        (C 'RunMethod').Text = 'Plan: 3 cert(s); journal=C:\Users\Administrator\AppData\Local\Temp\pkimig-gui-....jsonl'
        (C 'RunCounts').Text = '2 / 3'
        (C 'RunBar').Value = 66
        (C 'RunRate').Text = '0.30 s/key'
        (C 'RunEta').Text = 'About 1 h 50 min left - ready at 14:35'
        foreach ($u in 'mig-7e00000567a2466e8df88e012d000000000567', 'mig-7e00000105b3209b98e718a689000000000105') {
            [void](C 'GridKeys').Items.Add([pscustomobject]@{ EjbcaUsername = $u; Status = 'Completed'; KeyVerified = 'True'; Error = ''; IssuedCertificateRevoked = $true })
        }
        [void](C 'GridKeys').Items.Add([pscustomobject]@{ EjbcaUsername = 'mig-7e0000010684050d16d6daa86e000000000106'; Status = 'Running'; KeyVerified = ''; Error = ''; IssuedCertificateRevoked = $null })
        (C 'RunLog').Text = "mig-7e00000567...567  Completed`r`nmig-7e00000105...105  Completed`r`nmig-7e000001068...106  Recovering the archived key from the CA database..."
        Show-Step 5; Save-Preview 'step6-run'
        (C 'ResultSummary').Text = 'Reconciliation: 3 / 3 Migrated; not migrated: 0'
        foreach ($s in @(
                [pscustomobject]@{ EjbcaUsername = 'mig-7e00000567a2466e8df88e012d000000000567'; SerialNumber = '7e00000567a2466e8df88e012d000000000567'; Verdict = 'Migrated'; Reason = 'certificate present in EJBCA' },
                [pscustomobject]@{ EjbcaUsername = 'mig-7e00000105b3209b98e718a689000000000105'; SerialNumber = '7e00000105b3209b98e718a689000000000105'; Verdict = 'Migrated'; Reason = 'certificate present in EJBCA' },
                [pscustomobject]@{ EjbcaUsername = 'mig-7e0000010684050d16d6daa86e000000000106'; SerialNumber = '7e0000010684050d16d6daa86e000000000106'; Verdict = 'Migrated'; Reason = 'certificate present in EJBCA' })) {
            [void](C 'GridState').Items.Add($s)
        }
        Show-Step 6; Save-Preview 'step7-results'
    } catch { Write-Output ("PREVIEW ERROR: " + $_.Exception.Message) }
    exit 0
}

# the runspace that reads the certificate lists goes with the window
$window.Add_Closed({ try { if ($script:loadRunspace) { $script:loadRunspace.Close(); $script:loadRunspace.Dispose(); $script:loadRunspace = $null } } catch { } })

Update-CliAccessExpander          # a preset may have configured command-line access
if (-not $NoShow) { [void]$window.ShowDialog() }
