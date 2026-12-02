<#
.SYNOPSIS
    XAML/WPF wizard that recovers one migrated AD CS certificate with its archived key from EJBCA.
.DESCRIPTION
    Five steps over the PkiMigration module, SOAP only (the EJBCA web service and its client
    certificate; no EJBCA command line, no AD CS):

      1. Connect   - EJBCA URL and the administrator's client certificate from the user store; the
                     connection is tested before anything can be searched.
      2. Find      - search the end entities of EJBCA by any part of a subject DN (or a common name,
                     an OU, an organization, a username); pick one, then one of its certificates.
                     Certificates EJBCA issued itself (a by-product of an earlier recovery) are listed
                     but cannot be picked: only imported originals are recovered.
      3. Confirm   - the certificate, a ticket reference, the keystore folder and its password, and
                     what the recovery does on EJBCA.
      4. Recover   - in the background: the key is recovered and handed out with its ORIGINAL
                     certificate. EJBCA wraps a recovered key in a new certificate of its own; that one
                     is revoked again BEFORE the keystore is written, and a revocation EJBCA refuses
                     fails the recovery (nothing is handed out while that certificate is usable). The
                     end entity is locked.
      5. Result    - the keystore, the password (shown here, once), what was verified.

    Run as:  powershell -STA -File RecoverWizard.ps1
    Self-test (headless parse):  powershell -STA -File RecoverWizard.ps1 -SelfTest
    Headless run (needs -Preset): powershell -STA -File RecoverWizard.ps1 -AutoRun -Preset p.json

    The keystore holds the original certificate and the private key, nothing else. The journal next to
    it (recovery-journal.jsonl) records what was done to which certificate - never a password.

    Connect also asks EJBCA whether the administrator certificate may revoke (WS isAuthorized): without
    that right a recovery that revokes - the default - is refused before the key is recovered.

    The revocation of EJBCA's certificate can be unticked on the confirm page, after a confirmation that
    says what stays valid. The recovery then needs no right to revoke, and that certificate STAYS VALID:
    the result page and the journal name it, with the command that revokes it later.
#>
[CmdletBinding()]
param(
    [switch]$SelfTest,
    [string]$ModulePath,
    [string]$Preset,
    # headless: connect, search, pick, recover, report (what to search and where to put the keystore
    # comes from -Preset: TxtBaseUri, ClientThumbprint, ChkUntrusted, CmbField, CmbMatch, TxtSearch,
    # TxtFolder, TxtReference, ChkRevoke, ChkLock)
    [switch]$AutoRun,
    [string]$PickUsername,
    [string]$PickSerial,
    # with -AutoRun: keep the recovered keystore (it is deleted after the checks otherwise)
    [switch]$KeepKeystore,
    [string]$Preview,
    # Build the window and everything behind it but do not show it (used by the unit tests).
    [switch]$NoShow
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $ModulePath) { $ModulePath = Join-Path (Split-Path -Parent $here) 'PkiMigration.psd1' }

$XAML = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="EJBCA Key Recovery" Height="740" Width="1060"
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
    <Style TargetType="PasswordBox">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#C7D2E0"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,4"/>
      <Setter Property="FontSize" Value="13"/>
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
    <Style TargetType="RadioButton">
      <Setter Property="FontSize" Value="12.5"/>
      <Setter Property="Foreground" Value="#1F2937"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Margin" Value="0,0,18,0"/>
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
        <TextBlock Text="EJBCA Key Recovery" Foreground="White" FontSize="18" FontWeight="SemiBold"/>
        <TextBlock Text="Hand out a migrated AD CS certificate with its archived key, exactly as AD CS issued it - SOAP only"
                   Foreground="#D8E5FF" FontSize="11.5" Margin="0,3,0,0"/>
      </StackPanel>
    </Border>
    <!-- step chips -->
    <Border DockPanel.Dock="Top" Background="White" BorderBrush="#E3E8F0" BorderThickness="0,0,0,1" Padding="16,10">
      <StackPanel Orientation="Horizontal">
        <Border Name="Chip1" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText1" Style="{StaticResource ChipTextStyle}" Text="1 Connect"/></Border>
        <Border Name="Chip2" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText2" Style="{StaticResource ChipTextStyle}" Text="2 Find"/></Border>
        <Border Name="Chip3" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText3" Style="{StaticResource ChipTextStyle}" Text="3 Confirm"/></Border>
        <Border Name="Chip4" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText4" Style="{StaticResource ChipTextStyle}" Text="Recover"/></Border>
        <Border Name="Chip5" Style="{StaticResource ChipStyle}"><TextBlock Name="ChipText5" Style="{StaticResource ChipTextStyle}" Text="Result"/></Border>
      </StackPanel>
    </Border>
    <!-- status -->
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="#E3E8F0" BorderThickness="0,1,0,0" Padding="16,7">
      <TextBlock Name="StatusText" Text="Ready" Foreground="#64748B" FontSize="12"/>
    </Border>
    <!-- buttons -->
    <Border DockPanel.Dock="Bottom" Padding="16,12,16,10">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button Name="BtnBack"    Content="Back"          Style="{StaticResource SecondaryButton}" Width="96" Margin="0,0,8,0"/>
        <Button Name="BtnNext"    Content="Next"          Style="{StaticResource PrimaryButton}"   Width="96"/>
        <Button Name="BtnRecover" Content="Recover"       Style="{StaticResource PrimaryButton}"   Width="110" Visibility="Collapsed" Margin="8,0,0,0"/>
        <Button Name="BtnNew"     Content="New recovery"  Style="{StaticResource SecondaryButton}" Width="120" Visibility="Collapsed" Margin="8,0,0,0"/>
      </StackPanel>
    </Border>
    <Grid Margin="16,14,16,4">
      <Border Style="{StaticResource Card}">
        <Grid>
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <StackPanel Grid.Row="0" Margin="0,0,0,12">
            <TextBlock Name="StepTitle" FontSize="15" FontWeight="SemiBold" Foreground="#1F2937" Text="1. Connect to EJBCA"/>
            <TextBlock Name="StepHint" Style="{StaticResource Hint}" Text=""/>
          </StackPanel>
          <Grid Grid.Row="1">
            <!-- Step 1: connect -->
            <Grid Name="Step1">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <TextBlock Style="{StaticResource FieldLabel}" Text="EJBCA URL"/>
                <StackPanel Orientation="Horizontal">
                  <TextBox Name="TxtBaseUri" Width="380" HorizontalAlignment="Left" Text="https://ejbca:8443"/>
                  <CheckBox Name="ChkUntrusted" Content="Allow untrusted TLS (lab)" Margin="14,0,0,0"/>
                  <Button Name="BtnTest" Content="Test connection" Style="{StaticResource PrimaryButton}" Margin="14,0,0,0"/>
                </StackPanel>
                <TextBlock Style="{StaticResource FieldLabel}" Text="ADMINISTRATOR CERTIFICATE (CURRENTUSER\MY, WITH PRIVATE KEY)" Margin="0,12,0,4"/>
                <StackPanel Orientation="Horizontal">
                  <TextBox Name="TxtCertFilter" Width="380" Text=""/>
                  <Button Name="BtnLoadClientCerts" Content="Refresh" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0" Padding="10,3"/>
                </StackPanel>
              </StackPanel>
              <DataGrid Grid.Row="1" Name="GridClientCert" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,10,0,0" SelectionMode="Single"
                        MinHeight="100">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Subject" Binding="{Binding Subject}" Width="*" MinWidth="260"/>
                  <DataGridTextColumn Header="Issuer" Binding="{Binding Issuer}" Width="280"/>
                  <DataGridTextColumn Header="Thumbprint" Binding="{Binding Thumbprint}" Width="300"/>
                  <DataGridTextColumn Header="NotAfter" Binding="{Binding NotAfter}" Width="150"/>
                </DataGrid.Columns>
              </DataGrid>
            </Grid>
            <!-- Step 2: find -->
            <Grid Name="Step2" Visibility="Collapsed">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="5*"/><RowDefinition Height="Auto"/><RowDefinition Height="4*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0">
                <StackPanel Orientation="Horizontal">
                  <ComboBox Name="CmbField" Width="190" DisplayMemberPath="Text"/>
                  <ComboBox Name="CmbMatch" Width="120" Margin="8,0,0,0" DisplayMemberPath="Text"/>
                  <TextBox Name="TxtSearch" Width="320" Margin="8,0,0,0"/>
                  <Button Name="BtnSearch" Content="Search" Style="{StaticResource PrimaryButton}" Margin="10,0,0,0"/>
                </StackPanel>
                <TextBlock Style="{StaticResource Hint}" TextWrapping="Wrap"
                           Text="EJBCA is searched as its RA web does: any part of the subject DN finds the end entity (a common name, an OU...). EJBCA answers at most 100 per search."/>
              </StackPanel>
              <DataGrid Grid.Row="1" Name="GridEndEntities" AutoGenerateColumns="False" IsReadOnly="True" Margin="0,10,0,0" SelectionMode="Single">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Subject" Binding="{Binding SubjectDn}" Width="*" MinWidth="180"/>
                  <DataGridTextColumn Header="Subject Alt Name" Binding="{Binding SubjectAltName}" Width="200"/>
                  <DataGridTextColumn Header="End entity" Binding="{Binding Username}" Width="220"/>
                  <DataGridTextColumn Header="CA" Binding="{Binding CaName}" Width="160"/>
                  <DataGridTextColumn Header="Status" Binding="{Binding StatusName}" Width="110"/>
                </DataGrid.Columns>
              </DataGrid>
              <StackPanel Grid.Row="2" Margin="0,12,0,6">
                <TextBlock Style="{StaticResource FieldLabel}" Text="CERTIFICATES OF THE SELECTED END ENTITY (ONLY AN IMPORTED ORIGINAL CAN BE RECOVERED)" TextWrapping="Wrap" Name="TxtCertLabel"/>
                <TextBlock Name="TxtFindInfo" Style="{StaticResource Hint}" Text="Search, then select an end entity."/>
              </StackPanel>
              <DataGrid Grid.Row="3" Name="GridCerts" AutoGenerateColumns="False" IsReadOnly="True" SelectionMode="Single">
                <DataGrid.Columns>
                  <DataGridTextColumn Header="Source" Binding="{Binding SourceText}" Width="150"/>
                  <DataGridTextColumn Header="Serial number" Binding="{Binding SerialNumber}" Width="300"/>
                  <DataGridTextColumn Header="Valid from (UTC)" Binding="{Binding ValidFrom}" Width="170"/>
                  <DataGridTextColumn Header="Valid to (UTC)" Binding="{Binding ValidTo}" Width="170"/>
                  <DataGridTextColumn Header="State" Binding="{Binding StateText}" Width="*" MinWidth="140"/>
                </DataGrid.Columns>
              </DataGrid>
            </Grid>
            <!-- Step 3: confirm -->
            <ScrollViewer Name="Step3" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
              <StackPanel>
                <TextBox Name="TxtSelected" Style="{StaticResource InfoBox}" Height="84" TextWrapping="Wrap"/>
                <Grid Margin="0,12,0,0">
                  <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                  <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
                  <TextBlock Grid.Row="0" Grid.Column="0" Style="{StaticResource FieldLabel}" Text="TICKET / REFERENCE (GOES INTO THE JOURNAL)" Margin="0,0,16,6" VerticalAlignment="Center"/>
                  <TextBox Grid.Row="0" Grid.Column="1" Name="TxtReference" HorizontalAlignment="Left" Width="360"/>
                  <TextBlock Grid.Row="1" Grid.Column="0" Style="{StaticResource FieldLabel}" Text="KEYSTORE FOLDER" Margin="0,10,16,6" VerticalAlignment="Center"/>
                  <StackPanel Grid.Row="1" Grid.Column="1" Orientation="Horizontal" Margin="0,6,0,0">
                    <TextBox Name="TxtFolder" Width="520" HorizontalAlignment="Left"/>
                    <Button Name="BtnBrowse" Content="Browse..." Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                  </StackPanel>
                  <TextBlock Grid.Row="2" Grid.Column="0" Style="{StaticResource FieldLabel}" Text="FILE NAME" Margin="0,10,16,6" VerticalAlignment="Center"/>
                  <TextBox Grid.Row="2" Grid.Column="1" Name="TxtFileName" Width="520" HorizontalAlignment="Left" Margin="0,6,0,0"/>
                </Grid>
                <TextBlock Style="{StaticResource FieldLabel}" Text="KEYSTORE PASSWORD" Margin="0,12,0,4"/>
                <StackPanel Orientation="Horizontal">
                  <RadioButton Name="RbRandom" Content="Random - generated now, shown once when done" IsChecked="True"/>
                  <RadioButton Name="RbOwn" Content="My own:"/>
                  <PasswordBox Name="PwOwn" Width="190"/>
                  <TextBlock Style="{StaticResource FieldLabel}" Text="REPEAT" Margin="10,0,6,0" VerticalAlignment="Center"/>
                  <PasswordBox Name="PwOwn2" Width="190"/>
                </StackPanel>
                <CheckBox Name="ChkRevoke" Content="Revoke the certificate EJBCA issues during the recovery (nothing of EJBCA's own stays usable)" IsChecked="True" Margin="0,12,0,0"/>
                <CheckBox Name="ChkLock" Content="Lock the end entity afterwards (it stays recoverable, but cannot enrol)" IsChecked="True" Margin="0,6,0,0"/>
                <TextBox Name="TxtPlan" Style="{StaticResource InfoBox}" Margin="0,10,0,0" Height="124" TextWrapping="Wrap"/>
              </StackPanel>
            </ScrollViewer>
            <!-- Step 4: recovering -->
            <Grid Name="Step4" Visibility="Collapsed">
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
              <StackPanel Grid.Row="0" Margin="0,2,0,0">
                <TextBlock Name="P1" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P2" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P3" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P4" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P5" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P6" FontSize="13" Margin="0,4" Text=""/>
                <TextBlock Name="P7" FontSize="13" Margin="0,4" Text=""/>
              </StackPanel>
              <TextBox Grid.Row="1" Name="RunLog" FontFamily="Consolas" FontSize="11.5"
                       Background="#0B1220" Foreground="#D7E2F0" BorderBrush="#0B1220" Padding="10,8"
                       VerticalContentAlignment="Top" VerticalScrollBarVisibility="Auto" Margin="0,12,0,0"/>
            </Grid>
            <!-- Step 5: result -->
            <ScrollViewer Name="Step5" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
              <StackPanel>
                <TextBlock Name="ResultTitle" FontWeight="SemiBold" FontSize="14" Foreground="#1E3A8A" TextWrapping="Wrap"/>
                <TextBox Name="TxtResult" Style="{StaticResource InfoBox}" Margin="0,10,0,0" Height="250" TextWrapping="Wrap"/>
                <StackPanel Name="PanelPassword" Orientation="Horizontal" Margin="0,12,0,0" Visibility="Collapsed">
                  <TextBlock Style="{StaticResource FieldLabel}" Text="KEYSTORE PASSWORD - SHOWN HERE ONLY, IT EXISTS NOWHERE ELSE" Margin="0,0,14,0" VerticalAlignment="Center"/>
                  <PasswordBox Name="PwResult" Width="280"/>
                  <TextBox Name="TxtPasswordShown" Width="280" Visibility="Collapsed" FontFamily="Consolas"/>
                  <Button Name="BtnShowPassword" Content="Show" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                  <Button Name="BtnCopyPassword" Content="Copy" Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                </StackPanel>
                <StackPanel Orientation="Horizontal" Margin="0,12,0,0">
                  <Button Name="BtnOpenFolder" Content="Open keystore folder" Style="{StaticResource SecondaryButton}"/>
                  <Button Name="BtnDeleteCopy" Content="Delete the local copy..." Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
                  <Button Name="BtnExport" Content="Export report..." Style="{StaticResource SecondaryButton}" Margin="8,0,0,0"/>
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

$required = 'StepTitle','StepHint','StatusText','Step1','Step2','Step3','Step4','Step5',
    'TxtBaseUri','ChkUntrusted','BtnTest','TxtCertFilter','BtnLoadClientCerts','GridClientCert',
    'CmbField','CmbMatch','TxtSearch','BtnSearch','GridEndEntities','TxtFindInfo','TxtCertLabel','GridCerts',
    'TxtSelected','TxtReference','TxtFolder','BtnBrowse','TxtFileName','RbRandom','RbOwn','PwOwn','PwOwn2','ChkRevoke','ChkLock','TxtPlan',
    'P1','P2','P3','P4','P5','P6','P7','RunLog',
    'ResultTitle','TxtResult','PanelPassword','PwResult','TxtPasswordShown','BtnShowPassword','BtnCopyPassword',
    'BtnOpenFolder','BtnDeleteCopy','BtnExport',
    'BtnBack','BtnNext','BtnRecover','BtnNew',
    'Chip1','Chip2','Chip3','Chip4','Chip5','ChipText1','ChipText2','ChipText3','ChipText4','ChipText5'
foreach ($n in $required) { if (-not $window.FindName($n)) { Write-Error "Missing control '$n'."; exit 3 } }

function C([string]$name) { $window.FindName($name) }

# Read-only comes from here, never from the XAML: neither an IsReadOnly attribute on a text box nor a setter
# in a style for text boxes. With IsReadOnly in the XAML, Windows Server 2016/2019 with .NET Framework 4.8
# stop with "Cannot set unknown member 'System.Windows.Controls.TextBox.IsReadOnly'"; 4.8.1 (Windows 11,
# Server 2025) parses it. The InfoBox style used to make its text boxes read-only - now this does.
$script:readOnlyBoxes = 'TxtSelected', 'TxtPlan', 'TxtResult', 'TxtFileName', 'RunLog'
foreach ($n in $script:readOnlyBoxes) { (C $n).IsReadOnly = $true }

# Optional preset: map control names to values; combo selections are applied once their lists exist.
# Password boxes are never filled from a file: a keystore password is not something a preset holds.
$script:presetCombo = @{}
$script:presetValues = @{}
$presetApplied = 0
if ($Preset -and (Test-Path -LiteralPath $Preset)) {
    $p = Get-Content -LiteralPath $Preset -Raw | ConvertFrom-Json
    foreach ($prop in $p.PSObject.Properties) {
        $ctrl = $window.FindName($prop.Name)
        if (-not $ctrl) { $script:presetValues[$prop.Name] = [string]$prop.Value; continue }
        if ($ctrl -is [System.Windows.Controls.ComboBox]) { $script:presetCombo[$prop.Name] = [string]$prop.Value }
        elseif ($ctrl -is [System.Windows.Controls.Primitives.ToggleButton]) { $ctrl.IsChecked = [bool]$prop.Value }
        elseif ($ctrl -is [System.Windows.Controls.PasswordBox]) { continue }
        elseif ($ctrl.PSObject.Properties['Text']) { $ctrl.Text = [string]$prop.Value }
        $presetApplied++
    }
}

# A preset selection is applied whenever its list (re)loads.
function Select-PresetCombo([string]$name, [string]$matchProp) {
    if (-not $script:presetCombo.ContainsKey($name)) { return }
    $want = $script:presetCombo[$name]
    foreach ($item in (C $name).Items) {
        $v = if ($matchProp) { [string]$item.$matchProp } else { [string]$item }
        if ($v -eq $want -or [string]$item -eq $want) { (C $name).SelectedItem = $item; return }
    }
}

# Where a search looks and how it must match: what the operator reads <-> what Find-EjbcaEndEntity takes.
$searchFields = @(
    [pscustomobject]@{ Text = 'Subject DN';             Field = 'SubjectDn' }
    [pscustomobject]@{ Text = 'Common name (CN)';       Field = 'CommonName' }
    [pscustomobject]@{ Text = 'Organizational unit';    Field = 'OrganizationalUnit' }
    [pscustomobject]@{ Text = 'Organization';           Field = 'Organization' }
    [pscustomobject]@{ Text = 'End entity name';        Field = 'Username' }
)
foreach ($f in $searchFields) { [void](C 'CmbField').Items.Add($f) }
Select-PresetCombo 'CmbField' 'Field'
if (-not (C 'CmbField').SelectedItem) { (C 'CmbField').SelectedIndex = 0 }
$matchKinds = @(
    [pscustomobject]@{ Text = 'contains';    Match = 'Contains' }
    [pscustomobject]@{ Text = 'begins with'; Match = 'BeginsWith' }
    [pscustomobject]@{ Text = 'equals';      Match = 'Equals' }
)
foreach ($m in $matchKinds) { [void](C 'CmbMatch').Items.Add($m) }
Select-PresetCombo 'CmbMatch' 'Match'
if (-not (C 'CmbMatch').SelectedItem) { (C 'CmbMatch').SelectedIndex = 0 }

if ($SelfTest) {
    Write-Output ("SELFTEST OK: parsed XAML with {0} controls" -f $required.Count)
    $notReadOnly = @($script:readOnlyBoxes | Where-Object { -not (C $_).IsReadOnly })
    if ($notReadOnly.Count) { Write-Error "Text box(es) meant to be read-only are not: $($notReadOnly -join ', ')"; exit 5 }
    Write-Output ("SELFTEST OK: {0} text box(es) read-only, set from code" -f $script:readOnlyBoxes.Count)
    Write-Output ("SELFTEST OK: {0} XAML type(s) initialised before the XAML was read" -f $script:xamlTypes.Count)
    Write-Output ("ModulePath = {0} (exists={1})" -f $ModulePath, (Test-Path -LiteralPath $ModulePath))
    if ($Preset) { Write-Output ("Preset     = {0} (applied {1})" -f $Preset, $presetApplied) }
    exit 0
}

if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    Write-Error 'Run with: powershell -STA -File RecoverWizard.ps1'; exit 4
}

Import-Module $ModulePath -Force

$steps = @('Step1', 'Step2', 'Step3', 'Step4', 'Step5')
$titles = @('1. Connect to EJBCA', '2. Find the certificate', '3. Confirm the recovery', 'Recovering', 'Result')
$hints = @(
    'Enter the EJBCA URL, pick the administrator certificate and test the connection.',
    'Search for the end entity, pick it, then pick the certificate whose key to recover.',
    'Check what will be handed out and where the keystore goes.',
    'The key is recovered from EJBCA, verified and written - a few seconds.',
    'The keystore, its password (shown here only) and what was verified.'
)
# The steps of a recovery as the module journals them, and what each one does.
$stepOrder = @('resolve', 'setpassword', 'recover', 'verify', 'write', 'revoke', 'lock')
$stepText = @{
    resolve    = 'Reading the certificate from EJBCA'
    setpassword = 'Arming the end entity with a new password'
    recover    = 'Recovering the archived key from EJBCA'
    verify     = 'Verifying: the original certificate, and a key that belongs to it'
    write      = 'Writing the keystore'
    revoke     = "Revoking the certificate EJBCA issued for the recovery"
    lock       = 'Locking the end entity'
}

# --- state ----------------------------------------------------------------------
$script:step = 0
$script:testedKey = $null         # the EJBCA URL / certificate / TLS choice of the last passed connection test
$script:mayRevoke = $null         # ... and whether that certificate may revoke on it ($null: EJBCA did not say)
$script:keyRecovery = $null       # ... and whether key recovery is enabled on EJBCA (Test-EjbcaKeyRecovery)
$script:searchedKey = $null       # ... the one the listed end entities and certificates were read from
$script:job = $null               # the recovery that was started: PS, Handle, Started, Params
$script:done = $false             # it ended
$script:result = $null            # what Restore-EjbcaArchivedKey answered (a recovery that failed: $null)
$script:failure = $null           # ... and then why
$script:failureResult = $null     # ... and what the recovery answered before it failed
$script:failureDetail = @()
$script:resultPassword = $null    # a generated keystore password, until the operator leaves the result page
$script:deleted = $false          # the keystore was deleted from this computer after the recovery
$script:deletedAt = $null
$script:journal = $null
$script:journalOffset = 0         # how far the run journal has been read (bytes)
$script:stepsDone = @{}           # journal step records seen so far
$script:lastParams = $null        # the inputs of the last recovery (what its result page reports against)
$script:confirmOverride = $null   # the tests answer a confirmation with this instead of the dialog
$script:keepIssuedConfirmOverride = $null   # ... the one about leaving EJBCA's certificate valid (Confirm-KeepIssuedCertificate)
$script:saveFileOverride = $null  # ... and name the report's destination with this instead of a dialog
$script:clipboardText = $null     # what the wizard last put on the clipboard (the tests read this)
$script:openedFolder = $null      # the folder "Open keystore folder" was asked for (the tests read this)
$script:settingGrid = $false      # a grid is being refilled: its selection change is not the user's

# --- navigation -----------------------------------------------------------------
function Show-Step([int]$i) {
    $script:step = [Math]::Max(0, [Math]::Min($i, $steps.Count - 1))
    for ($k = 0; $k -lt $steps.Count; $k++) { (C $steps[$k]).Visibility = if ($k -eq $script:step) { 'Visible' } else { 'Collapsed' } }
    (C 'StepTitle').Text = $titles[$script:step]
    (C 'StepHint').Text = $hints[$script:step]
    for ($k = 0; $k -lt $steps.Count; $k++) {
        $chip = C ('Chip' + ($k + 1))
        $txt = C ('ChipText' + ($k + 1))
        if ($k -lt $script:step) { $chip.Background = '#E4EDFB'; $txt.Foreground = '#2563EB'; $txt.FontWeight = 'Normal' }
        elseif ($k -eq $script:step) { $chip.Background = '#2563EB'; $txt.Foreground = 'White'; $txt.FontWeight = 'SemiBold' }
        else { $chip.Background = '#EEF1F6'; $txt.Foreground = '#94A3B8'; $txt.FontWeight = 'Normal' }
    }
    (C 'BtnBack').IsEnabled = $script:step -gt 0
    (C 'BtnNext').Visibility = if ($script:step -lt 2) { 'Visible' } else { 'Collapsed' }
    (C 'BtnRecover').Visibility = if ($script:step -eq 2) { 'Visible' } else { 'Collapsed' }
    (C 'BtnNew').Visibility = if ($script:step -eq 4) { 'Visible' } else { 'Collapsed' }
    if ($script:step -eq 2) { Build-Confirm }
    # a result page is always drawn from what the recovery answered (reached again after going back)
    if ($script:step -eq 4 -and $script:done) { Show-Result }
    Update-NextEnabled
}
function Update-NextEnabled {
    # step 1 moves on only for inputs whose connection test passed; step 2 only with a recoverable certificate
    if ($script:step -eq 0) { (C 'BtnNext').IsEnabled = [bool]$script:testedKey -and ((Get-TargetKey) -eq $script:testedKey) }
    else { (C 'BtnNext').IsEnabled = [bool](Get-SelectedCertificate) }
}
function Go-ToStep([int]$i) {
    # the recover page needs a recovery that was started; the result page one that ended
    if ($i -eq 3 -and -not $script:job) { (C 'StatusText').Text = 'Nothing to recover yet: pick a certificate first (step 2).'; return }
    if ($i -eq 4 -and -not $script:done) { (C 'StatusText').Text = 'The result is available once a recovery has finished.'; return }
    Show-Step $i
}

# --- what a recovery depends on --------------------------------------------------
function Get-TargetKey {
    # Identifies the EJBCA this wizard is pointed at right now.
    $sel = (C 'GridClientCert').SelectedItem
    (@([string](C 'TxtBaseUri').Text, $(if ($sel) { [string]$sel.Thumbprint } else { '' }), [string][bool](C 'ChkUntrusted').IsChecked) |
        ForEach-Object { $_.Trim().ToLowerInvariant() }) -join '|'
}
function Get-AdminCertificate {
    $sel = (C 'GridClientCert').SelectedItem
    if (-not $sel) { throw 'Pick the administrator certificate first (step 1).' }
    Resolve-ClientCertificate -Thumbprint $sel.Thumbprint -RequirePrivateKey
}
function Get-SelectedCertificate {
    # The row picked in the certificate grid - only an imported original can be recovered, and only for
    # the EJBCA it was read from (the wizard may have been pointed at another EJBCA since).
    $row = (C 'GridCerts').SelectedItem
    if ($row -and $row.Recoverable -and $script:searchedKey -eq (Get-TargetKey)) { $row } else { $null }
}
function ConvertTo-SafeFileName([string]$Text) {
    $n = ($Text -replace '[<>:"/\\|?*\x00-\x1f]', '_').Trim().TrimEnd('.', ' ')
    if ($n.Length -gt 80) { $n = $n.Substring(0, 80).Trim() }
    $n
}
function Get-KeystoreFileName($Row) {
    # "<common name>-<serial>.pfx"; a file of that name that exists already is never overwritten.
    $cn = [regex]::Match([string]$Row.SubjectDn, '(?:^|,)\s*CN=([^,]+)')
    $base = if ($cn.Success) { ConvertTo-SafeFileName $cn.Groups[1].Value.Trim() } else { '' }
    if (-not $base) { $base = ConvertTo-SafeFileName ([string]$Row.Username) }
    if (-not $base) { $base = 'recovered' }
    $name = '{0}-{1}.pfx' -f $base, $Row.SerialNumber
    $dir = (C 'TxtFolder').Text.Trim()
    if ($dir -and (Test-Path -LiteralPath (Join-Path $dir $name))) {
        $name = '{0}-{1}-{2}.pfx' -f $base, $Row.SerialNumber, (Get-Date -Format 'yyyyMMdd-HHmmss')
    }
    $name
}

# --- Step 1: connect -------------------------------------------------------------
function Load-ClientCerts {
    $filter = (C 'TxtCertFilter').Text
    # The operator's pick survives a change of the filter (the list is rebuilt on every keystroke).
    $current = (C 'GridClientCert').SelectedItem
    $keepThumb = if ($current) { [string]$current.Thumbprint } else { $null }
    $all = @(Get-ClientCertificate)
    if ($filter) { $all = @($all | Where-Object { $_.Subject -like "*$filter*" -or $_.Issuer -like "*$filter*" -or $_.Thumbprint -like "*$filter*" }) }
    $all = @($all | Sort-Object NotAfter -Descending)
    $script:settingGrid = $true
    try {
        (C 'GridClientCert').SelectedItem = $null
        (C 'GridClientCert').Items.Clear()
        foreach ($c in $all) { [void](C 'GridClientCert').Items.Add($c) }
        if ($keepThumb) {
            foreach ($i in (C 'GridClientCert').Items) { if ($i.Thumbprint -eq $keepThumb) { (C 'GridClientCert').SelectedItem = $i; break } }
        }
        $want = if ($script:presetValues.ContainsKey('ClientThumbprint')) { $script:presetValues['ClientThumbprint'] } else { '' }
        if ($want -and -not (C 'GridClientCert').SelectedItem) {
            foreach ($i in (C 'GridClientCert').Items) { if ($i.Thumbprint -eq $want) { (C 'GridClientCert').SelectedItem = $i; break } }
        }
    } finally { $script:settingGrid = $false }
    (C 'StatusText').Text = "Certificates with a private key: $($all.Count)"
    Update-NextEnabled
}
function Test-TargetConnection {
    $uri = (C 'TxtBaseUri').Text.Trim()
    if (-not $uri) { throw 'Enter the EJBCA URL first.' }
    $allow = (C 'ChkUntrusted').IsChecked
    $cert = Get-AdminCertificate
    try {
        $ver = Test-EjbcaConnection -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow
    } catch {
        $hint = if (-not $allow -and $_.Exception.Message -match '(?i)certificate|trust|SSL|TLS|secure channel') {
            " (EJBCA presents a certificate this machine does not trust - tick 'Allow untrusted TLS' for a lab CA)"
        } else { '' }
        throw "$($_.Exception.Message)$hint"
    }
    $cas = @(Get-EjbcaCa -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow)
    # the wizard moves on only for exactly these inputs
    $script:testedKey = Get-TargetKey
    $kr = Test-EjbcaKeyRecovery -BaseUri $uri -ClientCertificate $cert -AllowUntrustedCertificate:$allow
    $script:keyRecovery = $kr
    $krNote = if ($kr.Enabled -eq $false) { ' - WARNING: key recovery is DISABLED in EJBCA System Configuration (enable it in Admin Web: System Configuration -> Basic Configurations -> Enable Key Recovery)' }
              elseif ($kr.Enabled -eq $true -and $kr.Authorized -eq $false) { ' - WARNING: this certificate is NOT authorized for key recovery on EJBCA (/ra_functionality/keyrecovery)' }
              elseif ($null -eq $kr.Enabled) { ' - EJBCA did not say whether key recovery is enabled' }
              else { '' }
    # Every recovery makes EJBCA issue a certificate of its own, which this wizard revokes at once (that is
    # the rule): that needs the right to revoke, known here and not after a key was recovered.
    $mayRevoke = Test-EjbcaAuthorization -Resource '/ra_functionality/revoke_end_entity' -BaseUri $uri -ClientCertificate $cert `
        -AllowUntrustedCertificate:$allow
    $script:mayRevoke = $mayRevoke
    $revokeNote = if ($mayRevoke -eq $false) { ' - WARNING: this certificate may NOT revoke on EJBCA: a recovery that revokes fails at its revocation (use a certificate that may, or untick the revocation on the confirm page)' }
                  elseif ($null -eq $mayRevoke) { ' - EJBCA did not say whether this certificate may revoke' }
                  else { '' }
    # another EJBCA (or certificate, or TLS choice) than the one that was searched: what was found there
    # does not belong here any more
    if ($script:searchedKey -and $script:searchedKey -ne $script:testedKey) {
        $script:settingGrid = $true
        try { (C 'GridEndEntities').SelectedItem = $null; (C 'GridEndEntities').Items.Clear() } finally { $script:settingGrid = $false }
        Clear-Certificates
        (C 'TxtFindInfo').Text = 'This is not the EJBCA that was searched: search again.'
    }
    (C 'StatusText').Text = "Connected: EJBCA $ver, $($cas.Count) CA(s)$krNote$revokeNote"
    Update-NextEnabled
}

# --- Step 2: find ----------------------------------------------------------------
function Invoke-Search {
    if (-not $script:testedKey -or (Get-TargetKey) -ne $script:testedKey) { throw 'Test the connection first (step 1).' }
    $text = (C 'TxtSearch').Text.Trim()
    $field = (C 'CmbField').SelectedItem
    $match = (C 'CmbMatch').SelectedItem
    if (-not $field -or -not $match) { throw 'Pick where to search and how to match.' }
    if (-not $text) { throw 'Enter what to search for.' }
    $uri = (C 'TxtBaseUri').Text.Trim()
    $allow = (C 'ChkUntrusted').IsChecked
    $cert = Get-AdminCertificate
    $script:settingGrid = $true
    try {
        (C 'GridEndEntities').SelectedItem = $null
        (C 'GridEndEntities').Items.Clear()
        $rows = @(Find-EjbcaEndEntity -SearchText $text -Field $field.Field -Match $match.Match -BaseUri $uri -ClientCertificate $cert `
            -AllowUntrustedCertificate:$allow)
        foreach ($r in $rows) { [void](C 'GridEndEntities').Items.Add($r) }
    } finally { $script:settingGrid = $false }
    $script:searchedKey = Get-TargetKey
    Clear-Certificates
    Update-NextEnabled
    $note = if ($rows.Count -ge 100) { ' EJBCA answers at most 100: narrow the search.' } else { '' }
    $noun = if ($rows.Count -eq 1) { 'end entity' } else { 'end entities' }
    (C 'TxtFindInfo').Text = "$($rows.Count) $noun found.$note Select one to see its certificates."
    (C 'StatusText').Text = "$($rows.Count) $noun found"
}
function Clear-Certificates {
    $script:settingGrid = $true
    try {
        (C 'GridCerts').SelectedItem = $null
        foreach ($row in @((C 'GridCerts').Items)) { if ($row.Certificate) { try { $row.Certificate.Dispose() } catch { } } }
        (C 'GridCerts').Items.Clear()
        (C 'TxtCertLabel').Text = 'CERTIFICATES OF THE SELECTED END ENTITY (ONLY AN IMPORTED ORIGINAL CAN BE RECOVERED)'
    } finally { $script:settingGrid = $false }
}
function Show-Certificates {
    # The end entity picked in the search grid: its certificates, told apart (one SOAP call each).
    if ($script:settingGrid) { return }
    $ee = (C 'GridEndEntities').SelectedItem
    Clear-Certificates
    if (-not $ee) { (C 'TxtFindInfo').Text = 'Search, then select an end entity.'; Update-NextEnabled; return }
    $uri = (C 'TxtBaseUri').Text.Trim()
    $allow = (C 'ChkUntrusted').IsChecked
    $cert = Get-AdminCertificate
    $rows = @(Get-EjbcaArchivedCertificate -Username $ee.Username -CaName $ee.CaName -BaseUri $uri -ClientCertificate $cert `
        -AllowUntrustedCertificate:$allow)
    # Told apart = an imported original is among the certificates, so the signature says which is which.
    # Without one (EJBCA holds the issuing CA's key, or no original is left) only the recovery attempt can
    # tell: the module then lets every certificate that is not revoked be picked.
    $toldApart = @($rows | Where-Object { $_.Source -eq 'Original' }).Count -gt 0
    $script:settingGrid = $true
    try {
        foreach ($r in $rows) {
            $state = if ($r.StatusError) { "unknown: $($r.StatusError)" }
                     elseif ($r.Recoverable -and -not $toldApart) { 'may hold the archived key - only a recovery attempt can tell' }
                     elseif ($r.Source -eq 'EjbcaIssued') { 'issued by EJBCA' + $(if ($r.Revoked) { ', revoked' } else { ', valid' }) }
                     elseif ($r.Revoked) { "revoked ($($r.ReasonName))" }
                     else { 'imported original - its archived key can be recovered' }
            [void](C 'GridCerts').Items.Add([pscustomobject]@{
                Username    = [string]$r.Username
                SerialNumber = [string]$r.SerialNumber
                SubjectDn   = [string]$r.SubjectDn
                IssuerDn    = [string]$r.IssuerDn
                Source      = [string]$r.Source
                SourceText  = [string]$r.SourceText
                Recoverable = [bool]$r.Recoverable
                Thumbprint  = [string]$r.Thumbprint
                ValidFrom   = $r.NotBeforeUtc.ToString('yyyy-MM-dd HH:mm')
                ValidTo     = $r.NotAfterUtc.ToString('yyyy-MM-dd HH:mm')
                StateText   = $state
                Certificate = $r.Certificate
            })
        }
    } finally { $script:settingGrid = $false }
    $items = @((C 'GridCerts').Items)
    $recoverable = @($items | Where-Object { $_.Recoverable })
    $issued = @($items | Where-Object { $_.Source -eq 'EjbcaIssued' })
    if ($toldApart) {
        (C 'TxtCertLabel').Text = 'CERTIFICATES OF THE SELECTED END ENTITY (ONLY AN IMPORTED ORIGINAL CAN BE RECOVERED)'
        (C 'TxtFindInfo').Text = "'$($ee.Username)': $($items.Count) certificate(s) - $($recoverable.Count) imported original(s) that can be recovered, $($issued.Count) issued by EJBCA. Pick one original."
    } else {
        (C 'TxtCertLabel').Text = 'CERTIFICATES OF THE SELECTED END ENTITY (EJBCA HOLDS THE ISSUING CA''S KEY OR NO ORIGINAL IS LEFT: PICK FROM YOUR RECORDS)'
        (C 'TxtFindInfo').Text = "'$($ee.Username)': $($items.Count) certificate(s), none signed by another CA, so the signature cannot tell the originals from EJBCA's own. Pick the certificate from your records: EJBCA refuses the key for one it issued itself."
    }
    $pick = $null
    if ($PickSerial) {
        $want = ($PickSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        foreach ($row in $recoverable) { if ($row.SerialNumber -eq $want) { $pick = $row } }
    } elseif ($recoverable.Count -eq 1) {
        $pick = $recoverable[0]          # one candidate: it is the one. Several: nothing is picked for the operator.
    }
    if ($pick) { (C 'GridCerts').SelectedItem = $pick }
    (C 'StatusText').Text = if ($recoverable.Count -gt 0) { "Certificates of '$($ee.Username)': $($recoverable.Count) may hold the archived key" }
                            else { "Certificates of '$($ee.Username)': none can be recovered here" }
    Update-NextEnabled
}

# --- Step 3: confirm ---------------------------------------------------------------
function Get-PasswordChoice {
    # 'Random' or 'Own'
    if ((C 'RbOwn').IsChecked) { 'Own' } else { 'Random' }
}
function Test-SameSecret($a, $b) {
    # Whether two SecureStrings hold the same text. They are compared where Windows keeps them, in memory
    # that is freed at once: the password of a PasswordBox is never made into a string in this wizard.
    if ($a.Length -ne $b.Length) { return $false }
    $pa = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($a)
    $pb = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($b)
    try {
        for ($i = 0; $i -lt $a.Length; $i++) {
            if ([Runtime.InteropServices.Marshal]::ReadInt16($pa, 2 * $i) -ne [Runtime.InteropServices.Marshal]::ReadInt16($pb, 2 * $i)) { return $false }
        }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pa)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pb)
    }
    $true
}
function Test-OwnPassword {
    # $null when the operator's password can be used; otherwise what is wrong with it
    $pw = (C 'PwOwn').SecurePassword
    if ($pw.Length -lt 8) { return 'The keystore password must have at least 8 characters.' }
    if (-not (Test-SameSecret $pw (C 'PwOwn2').SecurePassword)) { return 'The two password boxes do not match.' }
    $null
}
function Build-Confirm {
    $row = Get-SelectedCertificate
    if (-not $row) { return }
    $subjText = if ([string]::IsNullOrWhiteSpace([string]$row.SubjectDn)) { '(empty subject)' } else { [string]$row.SubjectDn }
    (C 'TxtSelected').Text = (@(
        "Subject    : $subjText",
        "End entity : $($row.Username)",
        "Serial     : $($row.SerialNumber)",
        "Valid      : $($row.ValidFrom) UTC to $($row.ValidTo) UTC"
    ) -join "`r`n")
    $dir = (C 'TxtFolder').Text.Trim()
    if ($dir) { (C 'TxtFileName').Text = Get-KeystoreFileName $row } else { (C 'TxtFileName').Text = '(pick the keystore folder)' }
    $lines = @(
        'What the recovery does on EJBCA (SOAP only):',
        "1. Reads the certificate and arms end entity '$($row.Username)' with a new password.",
        '2. Recovers the archived key. EJBCA hands it back wrapped in a certificate of its OWN.',
        '3. The keystore you get holds the ORIGINAL certificate above with that key - nothing else.'
    )
    if ((C 'ChkRevoke').IsChecked) { $lines += "4. Revokes the certificate EJBCA issued in step 2 - before anything is handed out: nothing of EJBCA's own stays usable." }
    else { $lines += '4. LEAVES the certificate EJBCA issued in step 2 VALID (unticked) - until it is revoked in EJBCA.' }
    if ((C 'ChkLock').IsChecked) { $lines += '5. Locks the end entity again: it stays recoverable, but cannot enrol.' }
    else { $lines += '5. Leaves the end entity as the recovery leaves it (unticked).' }
    $lines += ''
    $lines += 'The key is checked against the certificate before anything is written: a failed check writes nothing.'
    (C 'TxtPlan').Text = ($lines -join "`r`n")
}
function Test-Confirm {
    # $null when the recovery can start; otherwise what is missing
    if (-not (Get-SelectedCertificate)) { return 'Pick a certificate first (step 2).' }
    if (-not $script:testedKey -or (Get-TargetKey) -ne $script:testedKey) { return 'Test the connection first (step 1).' }
    $dir = (C 'TxtFolder').Text.Trim()
    if (-not $dir) { return 'Enter the keystore folder.' }
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return "The keystore folder '$dir' does not exist." }
    if ($script:keyRecovery -and $script:keyRecovery.Enabled -eq $false) {
        return 'Key recovery is disabled in EJBCA System Configuration: enable it in Admin Web (System Configuration -> Basic Configurations -> Enable Key Recovery -> Save) and test the connection again (step 1).'
    }
    if ($script:keyRecovery -and $script:keyRecovery.Enabled -eq $true -and $script:keyRecovery.Authorized -eq $false) {
        return 'This certificate is not authorized for key recovery on EJBCA (/ra_functionality/keyrecovery): connect with an authorized certificate (step 1).'
    }
    # The certificate EJBCA issues is revoked (the rule), and that needs the right to: known since the
    # connection test. Without it the recovery would fail after the key was recovered.
    if ((C 'ChkRevoke').IsChecked -and $script:mayRevoke -eq $false) {
        return 'This certificate may not revoke on EJBCA, so the recovery would fail at its revocation: connect with a certificate that may (step 1), or untick the revocation.'
    }
    if ((Get-PasswordChoice) -eq 'Own') { return (Test-OwnPassword) }
    $null
}

# --- the recovery -------------------------------------------------------------------
# The recovery runs in the background: SOAP calls plus a keystore rebuild take long enough to be seen.
$recoverScript = @'
param($p)
$ErrorActionPreference = 'Stop'
Import-Module $p.ModulePath -Force
$c = Resolve-ClientCertificate -Thumbprint $p.Thumbprint -RequirePrivateKey
Restore-EjbcaArchivedKey -Username $p.Username -SerialNumber $p.SerialNumber -IssuerDn $p.IssuerDn -BaseUri $p.BaseUri `
    -ClientCertificate $c -OutputPfxPath $p.OutputPfxPath -SecurePassword $p.SecurePassword `
    -KeepIssuedCertificate:([bool]$p.KeepIssuedCertificate) -SkipEndEntityLock:([bool]$p.SkipEndEntityLock) `
    -JournalPath $p.JournalPath -Reference $p.Reference -AllowUntrustedCertificate:([bool]$p.AllowUntrusted) -TimeoutSeconds 300
'@

function Set-ProgressLine([string]$Name, [ValidateSet('Pending', 'Done', 'Skipped', 'Failed')][string]$State, [string]$Note) {
    $i = [array]::IndexOf($stepOrder, $Name)
    if ($i -lt 0) { return }
    $mark = switch ($State) { 'Done' { [char]0x2713 } 'Failed' { [char]0x2717 } 'Skipped' { '-' } default { [char]0x25CB } }
    $text = '{0} {1}' -f $mark, $stepText[$Name]
    if ($State -eq 'Skipped') { $text += '   ' + $(if ($Note) { "($Note)" } else { '(not asked for)' }) }
    $ctl = C ('P' + ($i + 1))
    $ctl.Text = $text
    $ctl.Foreground = switch ($State) { 'Done' { '#1E3A8A' } 'Failed' { '#B91C1C' } 'Skipped' { '#94A3B8' } default { '#64748B' } }
}
function Reset-Progress($Params) {
    for ($i = 0; $i -lt $stepOrder.Count; $i++) {
        $name = $stepOrder[$i]
        $state = 'Pending'
        if ($name -eq 'revoke' -and $Params.KeepIssuedCertificate) { $state = 'Skipped' }
        if ($name -eq 'lock' -and $Params.SkipEndEntityLock) { $state = 'Skipped' }
        Set-ProgressLine $name $state
    }
    (C 'RunLog').Text = "journal: $($Params.JournalPath)"
}

function Confirm-KeepIssuedCertificate {
    # Asked when the operator unticks the revocation: EJBCA's certificate for this recovery then stays valid.
    if ($script:keepIssuedConfirmOverride) { return [bool](& $script:keepIssuedConfirmOverride) }
    if ($NoShow) { return $false }          # no window: nobody could answer, so the revocation stays on
    $text = @(
        'Leave the certificate EJBCA issues valid?',
        '',
        'The recovery makes EJBCA issue one certificate of its own around the recovered key. With the revocation',
        'unticked it stays valid until someone revokes it in EJBCA:',
        '  - same subject and public key as the original certificate;',
        '  - valid for the lifetime of the EJBCA certificate profile, whatever the original''s expiry;',
        '  - with a placeholder CA, trusted only where that CA''s certificate was installed as trusted;',
        '  - with the real CA''s key in EJBCA, a fully valid certificate of that CA;',
        '  - unknown to AD CS: revoking the original there does not revoke it.',
        '',
        'The recovery needs no right to revoke then. The result page and the journal name the certificate,',
        'with the command that revokes it later (Revoke-EjbcaIssuedCertificate).',
        '',
        'Leave it valid?'
    ) -join "`r`n"
    $answer = [System.Windows.MessageBox]::Show($window, $text, 'Leave the certificate EJBCA issues valid', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    return ($answer -eq [System.Windows.MessageBoxResult]::Yes)
}

function Start-Recovery {
    # never start a second recovery while one is still running
    if ($script:job -and -not $script:done) { (C 'StatusText').Text = 'A recovery is in progress - wait for it to finish.'; return $false }
    $problem = Test-Confirm
    if ($problem) { (C 'StatusText').Text = $problem; return $false }
    Build-Confirm
    $row = Get-SelectedCertificate
    $own = (Get-PasswordChoice) -eq 'Own'
    # A folder typed relative to where the wizard was started is made a full path here: the recovery runs
    # in a runspace of its own, which would take a relative path from the process's directory instead.
    $folder = ConvertTo-PkiFullPath ((C 'TxtFolder').Text.Trim())
    # a fresh journal offset and progress list per recovery; nothing of the previous result stays
    $script:journalOffset = 0
    $script:stepsDone = @{}
    $script:done = $false
    $script:result = $null
    $script:failureResult = $null
    $script:failure = $null
    $script:failureDetail = @()
    $script:resultPassword = $null
    $script:deleted = $false
    $script:deletedAt = $null
    (C 'ResultTitle').Text = ''
    (C 'TxtResult').Text = ''
    (C 'PwResult').Password = ''
    (C 'TxtPasswordShown').Text = ''
    (C 'TxtPasswordShown').Visibility = 'Collapsed'
    (C 'PwResult').Visibility = 'Visible'
    (C 'BtnShowPassword').Content = 'Show'
    (C 'PanelPassword').Visibility = 'Collapsed'
    $params = @{
        ModulePath   = $ModulePath
        Thumbprint   = [string](C 'GridClientCert').SelectedItem.Thumbprint
        BaseUri      = (C 'TxtBaseUri').Text.Trim()
        AllowUntrusted = [bool](C 'ChkUntrusted').IsChecked
        Username     = [string]$row.Username
        SerialNumber = [string]$row.SerialNumber
        IssuerDn     = [string]$row.IssuerDn
        OutputPfxPath = Join-Path $folder (C 'TxtFileName').Text
        # The operator's own keystore password goes to the recovery as the SecureString of the box - never as text
        SecurePassword = $(if ($own) { (C 'PwOwn').SecurePassword } else { $null })
        KeepIssuedCertificate = (-not [bool](C 'ChkRevoke').IsChecked)
        SkipEndEntityLock = (-not [bool](C 'ChkLock').IsChecked)
        JournalPath  = Join-Path $folder 'recovery-journal.jsonl'
        Reference    = (C 'TxtReference').Text.Trim()
        OwnPassword  = $own
        ValidFrom    = [string]$row.ValidFrom
        ValidTo      = [string]$row.ValidTo
    }
    $script:journal = $params.JournalPath
    Reset-Progress $params
    try {
        $ps = [powershell]::Create()
        [void]$ps.AddScript($recoverScript).AddArgument($params)
        $script:job = [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Started = (Get-Date); Params = $params }
    } catch {
        $script:job = $null
        (C 'StatusText').Text = "The recovery could not start: $($_.Exception.Message)"
        return $false
    }
    Show-Step 3
    (C 'StatusText').Text = "Recovering the key of certificate $($row.SerialNumber) from EJBCA..."
    $timer.Start()
    return $true
}

function Update-Recovery {
    # The timer tick: follow the journal, then collect the result once the runspace has ended.
    # Returns $true while the recovery is in flight.
    if (-not $script:job -or $script:done) { return $false }
    if ($script:journal -and (Test-Path -LiteralPath $script:journal)) {
        try {
            $tail = Get-PkiMigrationJournalTail -Path $script:journal -Offset $script:journalOffset
            $script:journalOffset = $tail.Offset
            foreach ($r in @($tail.Records)) {
                $name = [string]$r.Step
                if ($r.RecordType -eq 'Step' -and $name -and -not $script:stepsDone.ContainsKey($name)) {
                    $script:stepsDone[$name] = $true
                    # A step with a note was not needed (the revoke step when EJBCA issued no certificate)
                    $note = if ($r.PSObject.Properties['Note']) { [string]$r.Note } else { '' }
                    if ($note) { Set-ProgressLine $name 'Skipped' -Note $note } else { Set-ProgressLine $name 'Done' }
                    (C 'RunLog').Text = (C 'RunLog').Text + "`r`n" + ("{0}  {1}{2}" -f ([datetime]$r.TimestampUtc).ToUniversalTime().ToString('HH:mm:ss'), $stepText[$name], $(if ($note) { " - $note" } else { '' }))
                }
            }
        } catch { }
    }
    if ($script:job.Handle.IsCompleted) { Complete-Recovery; return $false }
    $true
}
function Complete-Recovery {
    $q = $script:job
    $script:done = $true
    $script:lastParams = $q.Params        # what this recovery was asked for: the result page reports against it
    $out = @(); $errs = @()
    try { $out = @($q.PS.EndInvoke($q.Handle)) } catch { $errs += $_.Exception.Message }
    $errs += @($q.PS.Streams.Error | ForEach-Object { $_.ToString() } | Where-Object { $_ })
    $q.PS.Dispose()
    # The copy of the operator's keystore password that went with the recovery is not needed any more
    if ($q.Params.SecurePassword) { $q.Params.SecurePassword.Dispose(); $q.Params.SecurePassword = $null }
    $r = @($out | Where-Object { $_ -and $_.PSObject.Properties['Outcome'] }) | Select-Object -Last 1
    if ($r -and $r.Outcome -eq 'Recovered') {
        $script:result = $r
        $script:failureResult = $null
    } else {
        $script:result = $null
        $script:failureResult = $r            # what the recovery said before it failed (a certificate still valid, a lock that failed)
        $script:failure = if ($r) { [string]$r.Error } else { '' }
        if (-not $script:failure) { $script:failure = ($errs -join ' ') }
        $script:failureDetail = @($errs)
        if ($r) { $script:failureDetail += @($r.Warnings) }
        # the line of the step that failed
        if ($r) {
            $name = [string]$r.Step
            if ($stepOrder -contains $name) { Set-ProgressLine $name 'Failed' }
        }
    }
    (C 'RunLog').Text = (C 'RunLog').Text + "`r`n" + $(if ($script:result) { 'recovered' } else { "FAILED: $($script:failure)" })
    # The revocation was unticked: the line of that step names the certificate that was left valid
    if ($script:result -and $script:result.PSObject.Properties['IssuedCertificateKept'] -and $script:result.IssuedCertificateKept) {
        Set-ProgressLine 'revoke' 'Skipped' -Note "left valid on request: $($script:result.IssuedCertificateSerial)"
    }
    Show-Step 4
    (C 'StatusText').Text = if ($script:result) { "Recovered: $($script:result.SubjectDn) - keystore $($script:result.PfxPath)" } else { 'The recovery FAILED - see the result page.' }
}

function Format-ResultText {
    # The result page: what was handed out, what was verified, what was changed on EJBCA.
    if (-not $script:result) {
        $lines = @('The recovery failed.', '', "Step and reason: $($script:failure)", '')
        $fr = $script:failureResult
        # A certificate of EJBCA's that is still valid is the one case in which EJBCA is NOT as it was: one that
        # was not asked for (the tick box was unticked), or one whose revocation EJBCA refused. Until 2026-11-29
        # the first case fell through to "any certificate EJBCA had issued was revoked".
        $onRequest = [bool]($script:lastParams -and $script:lastParams.KeepIssuedCertificate)
        $serial = if ($fr) { [string]$fr.IssuedCertificateSerial } else { '' }
        $keptByRecovery = [bool]($fr -and $fr.PSObject.Properties['IssuedCertificateKept'] -and $fr.IssuedCertificateKept)
        $stillValid = [bool]($serial -and ($onRequest -or $keptByRecovery -or $fr.IssuedCertificateRevoked -eq $false))
        if ($stillValid) {
            $lockText = if ($fr.EndEntityLocked -eq $true) { 'The end entity was locked again.' }
                        elseif ($null -eq $fr.EndEntityLocked) { 'The end entity was not armed for this recovery, so there was nothing to put back.' }
                        else { 'The end entity could NOT be locked again - see the warnings.' }
            $lines += "Nothing was written. $lockText"
            if ($onRequest) {
                $lines += "STILL VALID on EJBCA, as asked - the revocation was unticked: the certificate EJBCA issued for this attempt ($serial)."
            } else {
                $lines += "STILL VALID on EJBCA: the certificate EJBCA issued for this attempt ($serial)."
            }
            $lines += "Revoke it: Revoke-EjbcaIssuedCertificate -Username '$($fr.Username)' (or by its serial number in the EJBCA GUI)."
        } else {
            $lines += 'Nothing was written. EJBCA is as it was, apart from what the journal records'
            $lines += '(the end entity was locked again and any certificate EJBCA had issued was revoked).'
        }
        foreach ($w in @($script:failureDetail | Where-Object { $_ })) { $lines += "  $w" }
        return ($lines -join "`r`n")
    }
    $r = $script:result
    $p = $script:lastParams
    $validFrom = if ($p) { [string]$p.ValidFrom } else { '' }
    $validTo = if ($p) { [string]$p.ValidTo } else { '' }
    $issued = if ($r.PSObject.Properties['NoCertificateIssued'] -and $r.NoCertificateIssued) { "none - EJBCA handed the original certificate back (the end entity's profile reuses it), nothing to revoke"
              } elseif (-not $r.IssuedCertificateSerial) { 'none named by EJBCA'
              } elseif ($r.IssuedCertificateRevoked) { "$($r.IssuedCertificateSerial) - revoked"
              } elseif ($r.IssuedCertificateKept) { "$($r.IssuedCertificateSerial) - still valid (not asked to revoke)"
              } else { [string]$r.IssuedCertificateSerial }
    $lock = if ($null -eq $r.EndEntityLocked) { 'untouched' }
            elseif ($r.EndEntityLocked) { 'locked' }
            elseif ($p -and $p.SkipEndEntityLock) { 'left as the recovery finished (not asked)' }
            else { 'NOT locked - see the warnings' }
    $keystore = if ($script:deleted) { "$($r.PfxPath) - deleted from this computer at $($script:deletedAt)" } else { [string]$r.PfxPath }
    $lines = @(
        "Keystore      : $keystore",
        "Certificate   : $($r.SubjectDn)",
        "  Serial      : $($r.SerialNumber)",
        "  SHA-1       : $($r.Thumbprint)",
        "  SHA-256     : $($r.Sha256)",
        "  Valid       : $validFrom UTC to $validTo UTC",
        "Checked       : certificate identical to the one EJBCA holds - $(if ($r.CertificateVerified) { 'yes' } else { 'NO' })",
        "                private key belongs to that certificate - $(if ($r.KeyVerified) { 'yes' } else { 'NO' })",
        "EJBCA's own   : $issued",
        "End entity    : '$($r.Username)' $lock",
        "Journal       : $($r.JournalPath)"
    )
    if ($r.IssuedCertificateKept) {
        # the one thing of this recovery that stays usable: how to end that
        $lines += "Revoke it later: Revoke-EjbcaIssuedCertificate -Username '$($r.Username)' -SerialNumber $($r.IssuedCertificateSerial) -BaseUri <EJBCA URL> -ClientCertificate <administrator certificate>"
    }
    if (@($r.Warnings | Where-Object { $_ }).Count -gt 0) {
        $lines += 'Warnings:'
        foreach ($w in @($r.Warnings | Where-Object { $_ })) { $lines += "  $w" }
    }
    $lines -join "`r`n"
}

function Show-Result {
    if ($script:result) {
        # A generated password lives on this page and nowhere else: it stays while the wizard is open and
        # goes when a new recovery starts or the window closes. The operator's own needs no showing.
        if ($script:result.PSObject.Properties['PasswordGenerated'] -and $script:result.PasswordGenerated) {
            $script:resultPassword = [string]$script:result.Password
            (C 'PwResult').Password = $script:resultPassword
            (C 'PanelPassword').Visibility = 'Visible'
            $note = ' - the keystore password is on this page only: it is stored nowhere else'
        } else {
            $script:resultPassword = ''
            (C 'PanelPassword').Visibility = 'Collapsed'
            $note = ' - protected with the password you entered'
        }
        (C 'ResultTitle').Text = "Recovered: $($script:result.SubjectDn)$note"
    } else {
        (C 'ResultTitle').Text = 'Not recovered'
    }
    (C 'TxtResult').Text = Format-ResultText
    (C 'BtnDeleteCopy').IsEnabled = [bool]($script:result -and $script:result.PfxPath -and -not $script:deleted)
    (C 'BtnOpenFolder').IsEnabled = [bool]($script:result -and $script:result.PfxPath)
}
function Clear-ResultPassword {
    # A new recovery, or the window closing: the password of the last keystore leaves the wizard with it.
    $script:resultPassword = $null
    if ($script:result -and $script:result.PSObject.Properties['Password']) { try { $script:result.Password = '' } catch { } }
    if ($script:result -and $script:result.PSObject.Properties['PasswordSecure'] -and $script:result.PasswordSecure) { try { $script:result.PasswordSecure.Dispose() } catch { } }
    (C 'PwResult').Password = ''
    (C 'TxtPasswordShown').Text = ''
    (C 'TxtPasswordShown').Visibility = 'Collapsed'
    (C 'PwResult').Visibility = 'Visible'
    (C 'BtnShowPassword').Content = 'Show'
}
function Start-NewRecovery {
    # Back to the search, with the connection: the certificates of the end entity are read again.
    Clear-ResultPassword
    $script:done = $false
    $script:result = $null
    $script:failure = $null
    $script:job = $null
    (C 'ResultTitle').Text = ''
    (C 'TxtResult').Text = ''
    Show-Step 1
    if ((C 'GridEndEntities').SelectedItem) { Show-Certificates } else { Update-NextEnabled }
}

function Set-ClipboardText([string]$Text) {
    $script:clipboardText = $Text
    if (-not $NoShow) { try { [System.Windows.Clipboard]::SetText($Text) } catch { } }
}
function Export-Report {
    if (-not $script:result) { (C 'StatusText').Text = 'There is no report: the recovery failed.'; return }
    if ($script:saveFileOverride) { $path = [string](& $script:saveFileOverride) }
    else {
        $dlg = New-Object Microsoft.Win32.SaveFileDialog
        $dlg.Filter = 'JSON (*.json)|*.json'
        $dlg.FileName = 'recovery-report.json'
        $path = if ($dlg.ShowDialog($window) -eq $true) { $dlg.FileName } else { $null }
    }
    if ($path) {
        # never the password - nor its SecureString, whose length the JSON would show
        $report = [ordered]@{ GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o') }
        foreach ($p in $script:result.PSObject.Properties) { if ($p.Name -notin 'Password', 'PasswordSecure') { $report[$p.Name] = $p.Value } }
        $report['LocalCopyDeleted'] = $script:deleted
        $report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path -Encoding UTF8
        (C 'StatusText').Text = "Report: $path"
    }
}
function Confirm-DeleteCopy([string]$Path) {
    if ($script:confirmOverride) { return [bool](& $script:confirmOverride $Path) }
    $text = "Delete this keystore from this computer?`r`n`r`n$Path`r`n`r`nIt holds a private key. Do it once the password was handed over; the journal records the deletion."
    $answer = [System.Windows.MessageBox]::Show($window, $text, 'Delete the local copy', [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Warning)
    ($answer -eq [System.Windows.MessageBoxResult]::Yes)
}
function Remove-LocalCopy {
    if (-not $script:result -or $script:deleted -or -not $script:result.PfxPath) { return $false }
    $path = [string]$script:result.PfxPath
    if (-not (Test-Path -LiteralPath $path)) {
        $script:deleted = $true
        $script:deletedAt = 'unknown time'
        (C 'TxtResult').Text = Format-ResultText
        (C 'BtnDeleteCopy').IsEnabled = $false
        (C 'StatusText').Text = 'The keystore is not on this computer any more.'
        return $false
    }
    if (-not (Confirm-DeleteCopy $path)) { (C 'StatusText').Text = 'Cancelled - the keystore stays.'; return $false }
    Remove-Item -LiteralPath $path -Force
    $script:deleted = $true
    $script:deletedAt = (Get-Date -Format 'yyyy-MM-dd HH:mm')
    # the journal says the key was handed out; it must also say that this copy is gone
    try {
        Add-PkiMigrationJournalEntry -Path $script:result.JournalPath -Entry @{
            RecordType = 'LocalCopyDeleted'; Username = $script:result.Username; SerialNumber = $script:result.SerialNumber
            PfxPath = $path; DeletedUtc = (Get-Date).ToUniversalTime().ToString('o')
        }
    } catch { }
    (C 'TxtResult').Text = Format-ResultText
    (C 'BtnDeleteCopy').IsEnabled = $false
    (C 'StatusText').Text = "Keystore deleted: $path"
    $true
}
function Open-KeystoreFolder {
    if (-not $script:result -or -not $script:result.PfxPath) { return }
    $folder = Split-Path -Parent $script:result.PfxPath
    $script:openedFolder = $folder
    if ($NoShow) { return }
    if (Test-Path -LiteralPath $folder) { try { Start-Process -FilePath explorer.exe -ArgumentList $folder | Out-Null } catch { } }
}
function Toggle-Password {
    if (-not $script:resultPassword) { return }
    $shown = (C 'TxtPasswordShown').Visibility -eq 'Visible'
    if ($shown) {
        (C 'TxtPasswordShown').Visibility = 'Collapsed'
        (C 'TxtPasswordShown').Text = ''
        (C 'PwResult').Visibility = 'Visible'
        (C 'BtnShowPassword').Content = 'Show'
    } else {
        (C 'TxtPasswordShown').Text = $script:resultPassword
        (C 'TxtPasswordShown').Visibility = 'Visible'
        (C 'PwResult').Visibility = 'Collapsed'
        (C 'BtnShowPassword').Content = 'Hide'
    }
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
# a dispatcher callback must never throw: an unhandled exception here kills the whole window
$timer.Add_Tick({ try { if (-not (Update-Recovery)) { $timer.Stop() } } catch { (C 'StatusText').Text = "Progress update error: $($_.Exception.Message)" } })

# --- wiring ------------------------------------------------------------------------
(C 'BtnLoadClientCerts').Add_Click({ try { Load-ClientCerts } catch { (C 'StatusText').Text = $_.Exception.Message } })
(C 'TxtCertFilter').Add_TextChanged({ try { Load-ClientCerts } catch { } })
(C 'GridClientCert').Add_SelectionChanged({ Update-NextEnabled })
(C 'TxtBaseUri').Add_TextChanged({ Update-NextEnabled })
(C 'ChkUntrusted').Add_Checked({ Update-NextEnabled })
(C 'ChkUntrusted').Add_Unchecked({ Update-NextEnabled })
(C 'BtnTest').Add_Click({ try { Test-TargetConnection } catch { $script:testedKey = $null; (C 'StatusText').Text = "Connection failed: $($_.Exception.Message)"; Update-NextEnabled } })

(C 'BtnSearch').Add_Click({ try { Invoke-Search } catch { (C 'StatusText').Text = "Search failed: $($_.Exception.Message)" } })
(C 'TxtSearch').Add_KeyDown({ param($sender, $e) if ($e.Key -eq 'Return') { $e.Handled = $true; try { Invoke-Search } catch { (C 'StatusText').Text = "Search failed: $($_.Exception.Message)" } } })
(C 'GridEndEntities').Add_SelectionChanged({ try { Show-Certificates } catch { (C 'TxtFindInfo').Text = "The certificates could not be read: $($_.Exception.Message)"; (C 'StatusText').Text = 'Reading the certificates failed' } })
(C 'GridCerts').Add_SelectionChanged({
    # a certificate that cannot be recovered is information, not a choice
    if ($script:settingGrid) { return }
    $row = (C 'GridCerts').SelectedItem
    if ($row -and -not $row.Recoverable) {
        $script:settingGrid = $true
        try { (C 'GridCerts').SelectedItem = $null } finally { $script:settingGrid = $false }
        (C 'StatusText').Text = if ($row.Source -eq 'EjbcaIssued') { 'A certificate EJBCA issued itself is not recovered: pick an imported original.' } else { 'This certificate cannot be recovered here.' }
    }
    Update-NextEnabled
})
foreach ($n in 'ChkRevoke', 'ChkLock') {
    (C $n).Add_Checked({ Build-Confirm })
    (C $n).Add_Unchecked({ Build-Confirm })
}
(C 'ChkRevoke').Add_Click({
    try {
        # Only the operator's own click lands here; a preset (or the code) sets the tick without one.
        if (-not (C 'ChkRevoke').IsChecked -and -not (Confirm-KeepIssuedCertificate)) {
            (C 'ChkRevoke').IsChecked = $true
            (C 'StatusText').Text = 'The revocation stays on: nothing of EJBCA''s own stays valid after the recovery.'
        }
    } catch { }
})
(C 'TxtFolder').Add_TextChanged({ if ($script:step -eq 2) { Build-Confirm } })
(C 'BtnBrowse').Add_Click({
    Add-Type -AssemblyName System.Windows.Forms
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = 'Where the keystore (and the recovery journal) go'
    if ((C 'TxtFolder').Text.Trim()) { $dlg.SelectedPath = (C 'TxtFolder').Text.Trim() }
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { (C 'TxtFolder').Text = $dlg.SelectedPath }
})

(C 'BtnNext').Add_Click({ Go-ToStep ($script:step + 1) })
(C 'BtnBack').Add_Click({
    # from the result page back to the confirm page, not to the transient page of the recovery
    Go-ToStep $(if ($script:step -eq 4) { 2 } else { $script:step - 1 })
    if ($script:step -eq 1) { Update-NextEnabled }
})
(C 'BtnNew').Add_Click({ Start-NewRecovery })
(C 'BtnRecover').Add_Click({ try { Start-Recovery | Out-Null } catch { (C 'StatusText').Text = "Recovery error: $($_.Exception.Message)" } })
# the step chips are a navigation aid as well (guarded by Go-ToStep)
for ($k = 1; $k -le $steps.Count; $k++) {
    $chip = C ('Chip' + $k)
    $chip.Cursor = 'Hand'
    $chip.Add_MouseLeftButtonUp({
        param($sender, $e)
        $n = [int]([string]$sender.Name -replace '[^0-9]', '')
        if ($n -eq 4) { return }                    # the recover page is reached by starting one
        Go-ToStep ($n - 1)
    })
}
(C 'BtnShowPassword').Add_Click({ Toggle-Password })
(C 'BtnCopyPassword').Add_Click({ if ($script:resultPassword) { Set-ClipboardText $script:resultPassword; (C 'StatusText').Text = 'Keystore password copied to the clipboard.' } })
(C 'BtnOpenFolder').Add_Click({ Open-KeystoreFolder })
(C 'BtnDeleteCopy').Add_Click({ try { Remove-LocalCopy | Out-Null } catch { (C 'StatusText').Text = "The keystore could not be deleted: $($_.Exception.Message)" } })
(C 'BtnExport').Add_Click({ try { Export-Report } catch { (C 'StatusText').Text = "The report could not be written: $($_.Exception.Message)" } })
# whatever closes the window: no password stays in its controls
$window.Add_Closing({
    try {
        Clear-ResultPassword
        (C 'PwOwn').Password = ''
        (C 'PwOwn2').Password = ''
    } catch { }
})

# --- initial load -------------------------------------------------------------------
try { Load-ClientCerts } catch { }
Show-Step 0

if ($AutoRun) {
    # headless exercise of the exact path a run takes (no window); used to try the wizard on a host.
    $script:confirmOverride = $null
    try {
        function Out([string]$s) { Write-Output ('RA|' + $s) }
        $sel = (C 'GridClientCert').SelectedItem
        Out ("EJBCA: " + (C 'TxtBaseUri').Text + " ; client certificate: " + $(if ($sel) { $sel.Subject + ' ' + $sel.Thumbprint } else { '(none)' }))
        Test-TargetConnection
        Out ("connected: " + (C 'StatusText').Text)
        Out ("search: " + (C 'CmbField').Text + ' ' + (C 'CmbMatch').Text + " '" + (C 'TxtSearch').Text + "'")
        Invoke-Search
        $pick = $null
        foreach ($row in @((C 'GridEndEntities').Items)) {
            if ($PickUsername) { if ($row.Username -eq $PickUsername) { $pick = $row } }
            elseif (-not $pick) { $pick = $row }
        }
        if (-not $pick) { Out 'no end entity to pick'; exit 5 }
        (C 'GridEndEntities').SelectedItem = $pick            # lists its certificates at once
        Out ("end entity: " + $pick.Username + " ; " + (C 'TxtFindInfo').Text)
        foreach ($row in @((C 'GridCerts').Items)) { Out ("   certificate " + $row.SourceText + ' ' + $row.SerialNumber + ' ' + $row.ValidFrom + ' .. ' + $row.ValidTo + ' : ' + $row.StateText) }
        $row = Get-SelectedCertificate
        if (-not $row) { Out 'no recoverable certificate picked'; exit 5 }
        Show-Step 2
        $started = Start-Recovery
        $second = Start-Recovery                         # regression check: refused while one runs
        Out ("started={0} second-start-while-running={1} ; folder={2} ; file={3}" -f $started, $second, (C 'TxtFolder').Text, (C 'TxtFileName').Text)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while (-not $script:done -and $sw.Elapsed.TotalMinutes -lt 10) { Start-Sleep -Milliseconds 100; [void](Update-Recovery) }
        $timer.Stop()
        Out ("finished in {0:N0} ms ; status: {1}" -f $sw.ElapsedMilliseconds, (C 'StatusText').Text)
        Out ("progress lines: " + (@(foreach ($n in 'P1', 'P2', 'P3', 'P4', 'P5', 'P6', 'P7') {
            ((C $n).Text -replace ([string][char]0x2713), '[x]' -replace ([string][char]0x25CB), '[ ]' -replace ([string][char]0x2717), '[!]')
        }) -join ' | '))
        Out ("result title: " + (C 'ResultTitle').Text)
        foreach ($l in @((C 'TxtResult').Text -split "`r`n" | Where-Object { $_ })) { Out ('   ' + $l) }
        Out ("password shown: " + [bool]$script:resultPassword + " ; length " + ([string]$script:resultPassword).Length + " ; own: " + $script:job.Params.OwnPassword)
        if ($script:result -and $script:result.PfxPath -and (Test-Path -LiteralPath $script:result.PfxPath)) {
            # The keystore as it lies on disk, opened afresh: one certificate, the original, with a key
            # that signs what that certificate verifies. (The private key never leaves memory.)
            $bytes = [System.IO.File]::ReadAllBytes($script:result.PfxPath)
            $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet -bor [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
            $pw = if ($script:resultPassword) { $script:resultPassword } else { (New-Object System.Net.NetworkCredential('', (C 'PwOwn').SecurePassword)).Password }
            $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
            $col.Import($bytes, $pw, $flags)
            $first = $col[0]
            $data = [System.Text.Encoding]::UTF8.GetBytes('recover-wizard-check')
            $sig = ([System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($first)).SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $ok = ([System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($first)).VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            Out ("keystore on disk: {0} bytes ; certificates in it: {1} ; SHA-1 {2} ; has private key: {3} ; key signs, certificate verifies: {4} ; is the picked certificate: {5}" -f `
                $bytes.Length, $col.Count, $first.Thumbprint, $first.HasPrivateKey, $ok, ($first.Thumbprint -eq $row.Thumbprint))
            foreach ($c in $col) { $c.Dispose() }
            if ($KeepKeystore) { Out ("kept: " + $script:result.PfxPath) }
            else { Remove-Item -LiteralPath $script:result.PfxPath -Force; Out ("deleted after the check: " + (-not (Test-Path -LiteralPath $script:result.PfxPath)) + " ; journal: " + $script:journal) }
        }
    } catch { Write-Output ("RA|ERROR " + $_.Exception.Message + " (line " + $_.InvocationInfo.ScriptLineNumber + ")") }
    exit 0
}

if ($Preview) {
    # render every step to a PNG (offscreen, no window shown) so the layout can be reviewed
    function Save-Preview([string]$name) {
        $content = $window.Content
        $w = [double]$window.Width
        $h = [double]$window.Height
        $size = New-Object System.Windows.Size($w, $h)
        # two passes: a DataGrid header only recomputes star column widths on a later layout round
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
    function Preview-Row([string]$Username, [string]$Serial, [string]$Source, [string]$Text, [string]$State, [bool]$Recoverable) {
        [pscustomobject]@{ Username = $Username; SerialNumber = $Serial; SubjectDn = 'CN=jdoe,OU=Sales,O=Contoso'; IssuerDn = 'CN=Issuing-CA-1,DC=contoso,DC=com'
            Source = $Source; SourceText = $Text; Recoverable = $Recoverable; ValidFrom = '2025-03-04 09:12'; ValidTo = '2027-03-04 09:12'; StateText = $State; Certificate = $null }
    }
    try {
        if (-not (Test-Path -LiteralPath $Preview)) { New-Item -ItemType Directory -Force -Path $Preview | Out-Null }
        try { Load-ClientCerts } catch { }
        Show-Step 0; Save-Preview 'step1-connect'
        foreach ($r in @(
                [pscustomobject]@{ Username = 'mig-1a2b'; SubjectDn = 'CN=jdoe,OU=Sales,O=Contoso'; CaName = 'Issuing-CA-1'; StatusName = 'Generated'; Status = 40; CertificateProfile = 'ENDUSER'; EndEntityProfile = 'EMPTY'; Token = 'USERGENERATED'; KeyRecoverable = $false; SubjectAltName = '' },
                [pscustomobject]@{ Username = 'jdoe'; SubjectDn = 'CN=John Doe,OU=Sales,O=Contoso'; CaName = 'Issuing-CA-1'; StatusName = 'Generated'; Status = 40; CertificateProfile = 'ENDUSER'; EndEntityProfile = 'EMPTY'; Token = 'USERGENERATED'; KeyRecoverable = $true; SubjectAltName = '' })) {
            [void](C 'GridEndEntities').Items.Add($r)
        }
        $script:settingGrid = $true
        [void](C 'GridCerts').Items.Add((Preview-Row 'mig-1a2b' '230000005900CC416D4BBE0219000000000059' 'Original' 'Imported original' 'imported original - its archived key can be recovered' $true))
        [void](C 'GridCerts').Items.Add((Preview-Row 'mig-1a2b' '05A6728E4C8CCD07693D8094FAF92E7DDC6FA79C' 'EjbcaIssued' 'Issued by EJBCA' 'issued by EJBCA, revoked' $false))
        $script:settingGrid = $false
        (C 'TxtFindInfo').Text = "'mig-1a2b': 2 certificate(s) - 1 imported original(s) that can be recovered, 1 issued by EJBCA. Pick one original."
        Show-Step 1; Save-Preview 'step2-find'
        (C 'TxtFolder').Text = 'C:\Delivery'
        (C 'TxtReference').Text = 'INC-4711'
        (C 'GridCerts').SelectedIndex = 0
        Show-Step 2; Save-Preview 'step3-confirm'
        $script:job = [pscustomobject]@{ Params = @{ KeepIssuedCertificate = $false; SkipEndEntityLock = $false; JournalPath = 'C:\Delivery\recovery-journal.jsonl' } }
        Reset-Progress $script:job.Params
        foreach ($n in 'resolve', 'setpassword', 'recover') { Set-ProgressLine $n 'Done' }
        (C 'RunLog').Text = "journal: C:\Delivery\recovery-journal.jsonl`r`n14:02:11  Reading the certificate from EJBCA`r`n14:02:11  Arming the end entity with a new password`r`n14:02:12  Recovering the archived key from EJBCA"
        Show-Step 3; Save-Preview 'step4-recovering'
        $script:result = [pscustomobject]@{ Outcome = 'Recovered'; Step = 'done'; Error = $null; Username = 'mig-1a2b'; SerialNumber = '230000005900CC416D4BBE0219000000000059'
            SubjectDn = 'CN=jdoe,OU=Sales,O=Contoso'; Thumbprint = ('B7208DDD5772B734A5A4809FE4A9525E44E3A397'); Sha256 = ('a3f9c1' * 10) + '7e21'
            PfxPath = 'C:\Delivery\jdoe-230000005900CC416D4BBE0219000000000059.pfx'; Password = 'Kq7mpxWSeY29tLvN'; PasswordGenerated = $true
            KeyVerified = $true; CertificateVerified = $true; IssuedCertificateSerial = '05A6728E4C8CCD07693D8094FAF92E7DDC6FA79C'; IssuedCertificateRevoked = $true
            IssuedCertificateKept = $false; EndEntityLocked = $true; JournalPath = 'C:\Delivery\recovery-journal.jsonl'; Reference = 'INC-4711'; Warnings = @() }
        $script:done = $true
        $script:lastParams = $script:job.Params
        $script:job = $null
        Show-Step 4; Save-Preview 'step5-result'
    } catch { Write-Output ("PREVIEW ERROR: " + $_.Exception.Message + " (line " + $_.InvocationInfo.ScriptLineNumber + ")") }
    exit 0
}

if (-not $NoShow) { [void]$window.ShowDialog() }
